import { driver } from "./driver.ts";
import {
  acceptedDigests,
  expectedRoute,
  helperDigest,
  helperSource,
  model,
  PREVIOUS_HELPER_SHA256,
  Removal,
  Route,
  wrapperScript,
} from "./caddy.ts";
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import fc from "npm:fast-check@4.8.0";

// Fields of a real child resource: Swamp's DataWriter handle and the
// @swamp/ssh RunResult (the 2026.11.26.1 shape, with outputTruncated false).
const handleFields = (modelId: string) => ({
  dataId: "00000000-0000-4000-8000-0000000000d1",
  tags: {
    type: "resource",
    specName: "runResult",
    modelName: "YOUR_SSH_MODEL",
  },
  metadata: {
    contentType: "application/json",
    lifetime: "infinite",
    garbageCollection: 50,
    streaming: false,
    tags: {
      type: "resource",
      specName: "runResult",
      modelName: "YOUR_SSH_MODEL",
    },
    ownerDefinition: { ownerType: "model-method", ownerRef: modelId },
  },
});
const digestOf = async (text: string) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
    ),
  ).map((b) => b.toString(16).padStart(2, "0")).join("");
const longNetworks = Array.from(
  { length: 32 },
  (_, i) =>
    (0x2001 + i).toString(16) + ":db81:aaaa:bbbb:cccc:dddd:eeee:ffff/128",
);
const runFields = {
  transport: "ssh",
  startedAt: "2026-12-04T17:37:14.767Z",
  finishedAt: "2026-12-04T17:37:15.009Z",
  durationMs: 242,
  stderr: "",
  args: {
    interpreter: "python3",
    sudo: false,
    scriptBytes: 5186,
    okExitCodes: [0],
  },
  argv: ["ssh", "-p", "22", "--", "swamp@192.0.2.30", "python3 -"],
  outputTruncated: false,
};

Deno.test("Caddy transaction preserves routes, blocks drift and rolls back failed reloads", async () => {
  const tests = String.raw`
import unittest
from unittest.mock import patch
from types import SimpleNamespace
class Transactions(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=os.getcwd()); self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name); self.path=self.root/'Caddyfile'
        self.original=b'*.example.com {\n    tls {\n        dns cloudflare PRIVATE_TEST_SENTINEL\n    }\n    @existing host old.example.com\n    handle @existing {\n        reverse_proxy 192.0.2.10:8000\n    }\n}\n'
        self.path.write_bytes(self.original); self.path.chmod(0o640)
        self.caddy=self.root/'caddy'; self.systemctl=self.root/'systemctl'
        self.caddy.write_text('#!/usr/bin/env python3\nimport sys,pathlib\np=pathlib.Path(__file__).parent\nsys.exit(1 if (p/"invalid").exists() else 0)\n'); self.caddy.chmod(0o700)
        self.systemctl.write_text('#!/usr/bin/env python3\nimport sys,pathlib\np=pathlib.Path(__file__).parent\nif sys.argv[1]=="is-active": print("active")\nelse:\n f=p/"fail"\n if f.exists():\n  f.unlink();sys.exit(1)\n'); self.systemctl.chmod(0o700)
        self.p=dict(action='plan',requestId='test',configPath=str(self.path),caddyBinary=str(self.caddy),systemctlBinary=str(self.systemctl),name='notes',hostname='notes.example.com',wildcardDomain='example.com',upstream='192.0.2.20:8000',upstreamScheme='http',allowedCidrs=['192.0.2.0/24'],expectedSha256=digest(self.original))
    def test_plan(self):
        r=transaction(self.p); self.assertTrue(r['validated']); self.assertEqual(self.path.read_bytes(),self.original)
        self.assertNotIn('PRIVATE_TEST_SENTINEL',json.dumps(r)); self.assertIsNone(r['backupPath'])
    def test_apply_idempotent(self):
        self.p['action']='apply'; r=transaction(self.p); new=self.path.read_bytes()
        self.assertTrue(r['changed']); self.assertIn(b'@existing host old.example.com',new)
        backup=pathlib.Path(r['backupPath']); self.assertEqual(backup.read_bytes(),self.original)
        self.assertEqual(backup.stat().st_mode&0o777,0o600); self.assertEqual(self.path.stat().st_mode&0o777,0o640)
        self.p['expectedSha256']=digest(new); r=transaction(self.p); self.assertFalse(r['changed']); self.assertEqual(self.path.read_bytes(),new)
    def test_drift(self):
        self.path.write_bytes(self.original+b'# external edit\n')
        with self.assertRaisesRegex(RuntimeError,'changed since'): transaction(self.p)
        self.assertTrue(self.path.read_bytes().endswith(b'# external edit\n'))
    def test_validation_failure(self):
        (self.root/'invalid').touch(); self.p['action']='apply'
        with self.assertRaisesRegex(RuntimeError,'output withheld'): transaction(self.p)
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_reload_rollback(self):
        (self.root/'fail').touch(); self.p['action']='apply'
        with self.assertRaisesRegex(RuntimeError,'restored and reloaded'): transaction(self.p)
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_unmanaged_collision(self):
        self.p['hostname']='old.example.com'
        with self.assertRaisesRegex(RuntimeError,'outside this managed'): transaction(self.p)
    def test_import_refused(self):
        self.path.write_bytes(self.original+b'import other.conf\n'); self.p['expectedSha256']=digest(self.path.read_bytes())
        with self.assertRaisesRegex(RuntimeError,'Imported configuration'): transaction(self.p)
    def test_no_universal_network(self):
        for cidr in ['0.0.0.0/0','::/0','999.0.0.0/24','192.0.2.0/24\nrespond 200',True,1,None,{}]:
            self.p['allowedCidrs']=[cidr]
            with self.assertRaises((RuntimeError,ValueError)): transaction(self.p)
        for networks in [['0.0.0.0/1','128.0.0.0/1'],['::/1','8000::/1'],
                         ['0.0.0.0/1','128.0.0.0/2','192.0.0.0/2'],
                         ['192.0.2.0/24','8000::/1','::/1']]:
            self.p['allowedCidrs']=networks
            with self.assertRaisesRegex(RuntimeError,'non-universal'): transaction(self.p)
        # Overlap/duplicates are not additional address coverage; a gap remains.
        self.p['allowedCidrs']=['0.0.0.0/1','0.0.0.0/2','0.0.0.0/1','192.0.2.0/24']
        self.assertTrue(transaction(self.p)['validated'])
    def test_concurrent_content_or_metadata_change_during_validation(self):
        self.p['action']='apply'
        for change in ['p.write_bytes(p.read_bytes()+b"# changed")','p.chmod(0o600)']:
            self.path.write_bytes(self.original);self.path.chmod(0o640)
            self.caddy.write_text('#!/usr/bin/env python3\nimport pathlib\np=pathlib.Path(__file__).parent/"Caddyfile"\n'+change+'\n')
            with self.assertRaisesRegex(RuntimeError,'Concurrent configuration'):transaction(self.p)
            self.assertFalse((self.root/'.swamp-caddy-backups').exists())
            if 'chmod' in change:self.assertEqual(self.path.stat().st_mode&0o777,0o600)
            else:self.assertEqual(self.path.read_bytes(),self.original+b'# changed')
    def test_injection(self):
        for field,value in [('name','x\n}'),('hostname','notes.example.com\n}'),('upstream','192.0.2.20:80\nrespond 200'),('wildcardDomain','example.com.*')]:
            p=dict(self.p);p[field]=value
            with self.assertRaises(RuntimeError):transaction(p)
    def test_symlink(self):
        self.path.rename(self.root/'original'); self.path.symlink_to(self.root/'original')
        with self.assertRaisesRegex(RuntimeError,'regular absolute'): transaction(self.p)
    def test_duplicate_anchor(self):
        self.path.write_bytes(self.original+self.original); self.p['expectedSha256']=digest(self.path.read_bytes())
        with self.assertRaisesRegex(RuntimeError,'exactly one'): transaction(self.p)
    def test_https_plan_and_rollback(self):
        self.p.update(upstream='192.0.2.20:8443',upstreamScheme='https',upstreamCaFile='/etc/caddy/trust/example-root-ca.pem')
        with patch.dict(globals(),validate_ca_file=lambda p:p):
            r=transaction(self.p)
            self.assertIn('reverse_proxy https://192.0.2.20:8443 {',r['route'])
            self.assertIn('tls_trust_pool file /etc/caddy/trust/example-root-ca.pem',r['route'])
            self.assertIn('not remote_ip 192.0.2.0/24',r['route'])
            self.assertNotIn('insecure',r['route']);self.assertEqual(self.path.read_bytes(),self.original)
            (self.root/'fail').touch(); self.p['action']='apply'
            with self.assertRaisesRegex(RuntimeError,'restored and reloaded'): transaction(self.p)
            self.assertEqual(self.path.read_bytes(),self.original)
    def test_https_requires_scoped_ca(self):
        for ca in [None,'/tmp/ca.pem','/etc/caddy/trust/../ca.pem','/etc/caddy/trust/a.pem\nrespond 200']:
            p=dict(self.p,upstreamScheme='https',upstreamCaFile=ca)
            with self.assertRaisesRegex(RuntimeError,'CA file must'): transaction(p)
        with self.assertRaisesRegex(RuntimeError,'Invalid upstream scheme'): transaction(dict(self.p,upstreamScheme='ftp'))
        with self.assertRaisesRegex(RuntimeError,'HTTP upstream must'): transaction(dict(self.p,upstreamCaFile='/etc/caddy/trust/ca.pem'))
    def test_ca_permissions_and_public_only(self):
        from unittest.mock import MagicMock
        ca=MagicMock();ca.parent=MagicMock()
        ca.is_symlink.return_value=False;ca.parent.is_symlink.return_value=False
        ca.is_file.return_value=True
        ca.stat.return_value=SimpleNamespace(st_uid=0,st_mode=0o100644,st_size=100)
        ca.parent.stat.return_value=SimpleNamespace(st_uid=0,st_mode=0o40755)
        ca.read_text.return_value='-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----'
        with patch.object(pathlib,'Path',return_value=ca):
            self.assertEqual(validate_ca_file('/etc/caddy/trust/ca.pem'),'/etc/caddy/trust/ca.pem')
            ca.is_symlink.return_value=True
            with self.assertRaisesRegex(RuntimeError,'symlinks'):validate_ca_file('/etc/caddy/trust/ca.pem')
            ca.is_symlink.return_value=False
            ca.stat.return_value=SimpleNamespace(st_uid=1000,st_mode=0o100644,st_size=100)
            with self.assertRaisesRegex(RuntimeError,'root-owned'):validate_ca_file('/etc/caddy/trust/ca.pem')
            ca.stat.return_value=SimpleNamespace(st_uid=0,st_mode=0o100666,st_size=100)
            with self.assertRaisesRegex(RuntimeError,'root-owned'):validate_ca_file('/etc/caddy/trust/ca.pem')
            ca.stat.return_value=SimpleNamespace(st_uid=0,st_mode=0o100644,st_size=100)
            ca.read_text.return_value='-----BEGIN PRIVATE KEY-----'
            with self.assertRaisesRegex(RuntimeError,'public certificates'):validate_ca_file('/etc/caddy/trust/ca.pem')
    def test_remove_exact_managed_route(self):
        self.p['action']='apply';transaction(self.p);installed=self.path.read_bytes()
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']}
        p.update(action='remove',expectedSha256=digest(installed))
        r=transaction(p)
        self.assertTrue(r['changed']);self.assertTrue(r['validated']);self.assertIsNone(r['route'])
        self.assertEqual(self.path.read_bytes(),self.original)
        self.assertEqual(pathlib.Path(r['backupPath']).read_bytes(),installed)
    def test_remove_absent_is_idempotent(self):
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain','expectedSha256']}
        p['action']='remove';r=transaction(p)
        self.assertFalse(r['changed']);self.assertTrue(r['validated']);self.assertEqual(self.path.read_bytes(),self.original)
    def test_remove_refuses_identity_mismatch(self):
        self.p['action']='apply';transaction(self.p);installed=self.path.read_bytes()
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','wildcardDomain']}
        p.update(action='remove',hostname='other.example.com',expectedSha256=digest(installed))
        with self.assertRaisesRegex(RuntimeError,'identity differs'):transaction(p)
        self.assertEqual(self.path.read_bytes(),installed)
    def test_inspect(self):
        self.p['action']='inspect';r=transaction(self.p)
        self.assertEqual(r['beforeSha256'],digest(self.original));self.assertTrue(r['serviceActive']);self.assertIsNone(r['route'])
    def test_inactive_inspection_is_observation_not_transport_failure(self):
        self.systemctl.write_text('#!/usr/bin/env python3\nimport sys\nprint("inactive");sys.exit(3)\n')
        self.p['action']='inspect';r=transaction(self.p)
        self.assertFalse(r['serviceActive']);self.assertEqual(r['beforeSha256'],digest(self.original))
        self.p['action']='apply'
        with self.assertRaisesRegex(RuntimeError,'already be active'):transaction(self.p)
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_marker_suffix_does_not_authorize_removal(self):
        self.p['action']='apply';transaction(self.p)
        installed=self.path.read_bytes().replace(b'swamp-caddy notes',b'swamp-caddy notes_suffix')
        self.path.write_bytes(installed)
        self.p.update(action='remove',expectedSha256=digest(installed))
        with self.assertRaisesRegex(RuntimeError,'markers'):transaction(self.p)
        self.assertEqual(self.path.read_bytes(),installed)
    def test_unmanaged_host_case_and_terminal_dot_are_equivalent(self):
        for host in [b'NOTES.EXAMPLE.COM',b'notes.example.com.',b'NOTES.EXAMPLE.COM.']:
            original=self.original.replace(b'old.example.com',host)
            self.path.write_bytes(original);self.p['expectedSha256']=digest(original)
            with self.assertRaisesRegex(RuntimeError,'outside this managed'):transaction(self.p)
            self.assertEqual(self.path.read_bytes(),original)
    def test_unsafe_paths_do_not_mutate(self):
        for path in [self.root,self.path,self.caddy,self.systemctl]:
            mode=path.stat().st_mode&0o777;path.chmod(mode|0o022)
            with self.assertRaisesRegex(RuntimeError,'not writable'):transaction(self.p)
            path.chmod(mode);self.assertEqual(self.path.read_bytes(),self.original)
        alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError,'symlinks'):transaction(dict(self.p,configPath=str(alias/'Caddyfile')))
        with self.assertRaisesRegex(RuntimeError,'canonical'):transaction(dict(self.p,configPath=str(self.root)+'/../'+self.root.name+'/Caddyfile'))
    def test_backups_are_bounded_and_foreign_entries_survive(self):
        self.p['action']='apply';r=transaction(self.p);backups=pathlib.Path(r['backupPath']).parent
        foreign=backups/'operator-notes';foreign.write_bytes(b'keep');foreign.chmod(0o600)
        link=backups/('b'*64+'-'+'c'*32+'.Caddyfile');link.symlink_to(foreign)
        for i in range(7):
            current=self.path.read_bytes();self.p.update(expectedSha256=digest(current),upstream='192.0.2.20:'+str(8100+i))
            r=transaction(self.p)
        owned=[p for p in backups.iterdir() if p.is_file() and not p.is_symlink() and re.fullmatch(r'[a-f0-9]{64}-[a-f0-9]{32}\.Caddyfile',p.name)]
        self.assertEqual(len(owned),5);self.assertIn(pathlib.Path(r['backupPath']),owned)
        self.assertEqual(foreign.read_bytes(),b'keep');self.assertTrue(link.is_symlink())
        for i in range(7):
            self.p.update(expectedSha256=digest(self.path.read_bytes()),upstream='192.0.2.20:'+str(8200+i))
            (self.root/'fail').touch()
            with self.assertRaisesRegex(RuntimeError,'restored and reloaded'):transaction(self.p)
        owned=[p for p in backups.iterdir() if p.is_file() and not p.is_symlink() and re.fullmatch(r'[a-f0-9]{64}-[a-f0-9]{32}\.Caddyfile',p.name)]
        self.assertEqual(len(owned),5);self.assertEqual(foreign.read_bytes(),b'keep')
    def test_command_output_and_time_are_bounded(self):
        self.caddy.write_text('#!/usr/bin/env python3\nimport os\nos.write(1,b"x"*1000000)\n');self.caddy.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError,'output limit'):transaction(self.p)
        self.assertEqual(self.path.read_bytes(),self.original)
        self.caddy.write_text('#!/usr/bin/env python3\nimport os\nos.write(2,b"PRIVATE_TEST_SENTINEL"*100000)\n');self.caddy.chmod(0o700)
        self.assertTrue(transaction(self.p)['validated'])
        start=time.monotonic()
        with self.assertRaisesRegex(RuntimeError,'deadline'):bounded_process([sys.executable,'-c','import time;time.sleep(30)'],timeout=0.15)
        self.assertLess(time.monotonic()-start,2)
    def redirect_block(self,networks='192.0.2.0/24',target='/dashboard'):
        return ('    # BEGIN swamp-caddy notes\n    @swamp_notes host notes.example.com\n    handle @swamp_notes {\n'
            '        @outside_notes not remote_ip '+networks+'\n        respond @outside_notes "Forbidden" 403\n'
            '        @root_notes {\n            path /\n            method GET\n            header Accept *text/html*\n'
            '            not header Upgrade *\n            remote_ip '+networks+'\n        }\n'
            '        redir @root_notes '+target+' 302\n        reverse_proxy 192.0.2.20:8000\n    }\n    # END swamp-caddy notes\n')
    def test_root_redirect_exact_block_and_round_trip(self):
        self.p['action']='apply';transaction(self.p);plain=self.path.read_bytes()
        self.p.update(rootRedirect='/dashboard',expectedSha256=digest(plain));r=transaction(self.p)
        self.assertTrue(r['changed']);self.assertEqual(r['route'],self.redirect_block())
        redirected=self.path.read_bytes();self.assertIn(self.redirect_block().encode(),redirected)
        self.assertIn(b'@existing host old.example.com',redirected)
        # Everything outside the managed block is byte-identical.
        self.assertEqual(redirected.replace(self.redirect_block().encode(),b''),self.original)
        # The new shape re-parses: re-apply is a no-op, removal restores the original.
        self.p['expectedSha256']=digest(redirected);r=transaction(self.p);self.assertFalse(r['changed'])
        # Dropping rootRedirect restores the exact pre-redirect bytes (rollback digest).
        del self.p['rootRedirect'];r=transaction(self.p)
        self.assertTrue(r['changed']);self.assertEqual(self.path.read_bytes(),plain);self.assertEqual(r['afterSha256'],digest(plain))
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']}
        self.p.update(rootRedirect='/dashboard',expectedSha256=digest(plain));transaction(self.p)
        p.update(action='remove',expectedSha256=digest(self.path.read_bytes()));transaction(p)
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_root_redirect_https_and_old_shape_sibling_coexist(self):
        sibling=render_block('older','older.example.com','192.0.2.30:8000',['192.0.2.0/24'])
        original=self.original.replace(b'*.example.com {\n',b'*.example.com {\n'+sibling.encode())
        self.path.write_bytes(original)
        self.p.update(action='apply',rootRedirect='/dashboard',expectedSha256=digest(original),
            upstream='192.0.2.20:8443',upstreamScheme='https',upstreamCaFile='/etc/caddy/trust/example-root-ca.pem')
        with patch.dict(globals(),validate_ca_file=lambda p:p):
            r=transaction(self.p);self.assertEqual(len(r['route'].splitlines()),20)
            after=self.path.read_bytes();self.assertIn(sibling.encode(),after)
            self.p['expectedSha256']=digest(after);self.assertFalse(transaction(self.p)['changed'])
            self.assertEqual(managed_blocks(after.decode()).keys(),{'notes','older'})
    def test_root_redirect_rejects_unsafe_targets(self):
        for target in ['/','//other.example.com','https://other.example.com','dashboard','/a b','/a\nrespond 200','/{query}','/a?b','/a#b','/a//b','/a/','/.','/..','/./a','/../a','/dashboard/..','/a/./b','/a/../b','/'+'a'*128,'',None,True,1,['/a'],{}]:
            with self.assertRaisesRegex(RuntimeError,'Root redirect'): transaction(dict(self.p,rootRedirect=target))
        self.assertEqual(self.path.read_bytes(),self.original)
        for target in ['/dashboard','/apps/x','/.well-known','/a.b/c..d','/...']:
            self.assertEqual(root_redirect(target),target)
    def test_root_redirect_tampered_block_is_not_owned(self):
        self.p.update(action='apply',rootRedirect='/dashboard');transaction(self.p);installed=self.path.read_bytes()
        for old,new in [(b' 302\n',b' 308\n'),(b'            remote_ip 192.0.2.0/24\n',b'            remote_ip 0.0.0.0/1\n'),
                        (b'redir @root_notes /dashboard',b'redir @root_notes //other.example.com'),(b'redir @root_notes /dashboard',b'redir @root_notes /dashboard/..'),
                        (b'            method GET\n',b'            method POST\n'),(b'            not header Upgrade *\n',b'            path /x\n')]:
            tampered=installed.replace(old,new);self.assertNotEqual(tampered,installed)
            self.path.write_bytes(tampered);self.p['expectedSha256']=digest(tampered)
            with self.assertRaisesRegex(RuntimeError,'Malformed managed markers'):transaction(self.p)
            self.assertEqual(self.path.read_bytes(),tampered)
    def test_redirect_path_naming_a_host_does_not_block_that_route(self):
        # Route other redirects to /notes.example.com: a local path, not a host
        # reference, so notes can still be planned, applied and removed.
        other=dict(self.p,action='apply',name='other',hostname='other.example.com',rootRedirect='/notes.example.com')
        transaction(other);staged=self.path.read_bytes()
        self.assertIn(b'redir @root_other /notes.example.com 302',staged)
        self.p.update(expectedSha256=digest(staged));self.assertTrue(transaction(self.p)['validated'])
        self.p['action']='apply';self.assertTrue(transaction(self.p)['changed'])
        both=self.path.read_bytes();self.assertEqual(managed_blocks(both.decode()).keys(),{'notes','other'})
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']}
        p.update(action='remove',expectedSha256=digest(both));self.assertTrue(transaction(p)['changed'])
        self.assertEqual(self.path.read_bytes(),staged)
        # Re-applying other without its redirect (the downgrade step) also works.
        del other['rootRedirect'];other['expectedSha256']=digest(staged);self.assertTrue(transaction(other)['changed'])
    def test_real_host_references_are_still_refused(self):
        # Outside verified managed blocks nothing is masked, including a line
        # that copies the managed redirect shape, and another route's host
        # matcher inside a managed block is still a reference.
        for extra in [b'    redir /x https://notes.example.com 302\n',b'        redir @root_old /notes.example.com 302\n',
                      b'    @notes_alias host notes.example.com\n']:
            original=self.original.replace(b'    @existing host',extra+b'    @existing host')
            self.path.write_bytes(original);self.p.update(expectedSha256=digest(original))
            with self.assertRaisesRegex(RuntimeError,'outside this managed'): transaction(self.p)
            self.assertEqual(self.path.read_bytes(),original)
        self.path.write_bytes(self.original)
        transaction(dict(self.p,action='apply',name='first',expectedSha256=digest(self.original)))
        installed=self.path.read_bytes();self.p.update(name='second',expectedSha256=digest(installed))
        with self.assertRaisesRegex(RuntimeError,'outside this managed'): transaction(self.p)
    def test_previous_helper_invariants(self):
        # (b) Without a redirect the render is byte-identical to the 2026.10.15.1
        # helper; (c) blocks that helper wrote (8 and 12 lines) still parse and
        # re-apply without change.
        old={}
        exec(OLD_RENDER_BLOCK,old)
        cases=[('notes','notes.example.com','192.0.2.20:8000',['192.0.2.0/24','2001:db8::/64'],'http',None),
               ('tls_site','tls-site.example.com','[2001:db8::20]:8443',['198.51.100.0/24'],'https','/etc/caddy/trust/example-root-ca.pem')]
        for case in cases: self.assertEqual(render_block(*case),old['render_block'](*case))
        text=self.original.decode().replace('*.example.com {\n','*.example.com {\n'+''.join(old['render_block'](*c) for c in cases))
        self.path.write_text(text)
        blocks=managed_blocks(text)
        self.assertEqual(sorted((n,len(text[a:b].splitlines())) for n,(a,b,_,_) in blocks.items()),[('notes',8),('tls_site',12)])
        self.p.update(action='apply',allowedCidrs=['192.0.2.0/24','2001:db8::/64'],expectedSha256=digest(text.encode()))
        r=transaction(self.p);self.assertFalse(r['changed']);self.assertEqual(self.path.read_text(),text)
    def login_fixture(self,content=None):
        # The disposable directory stands in for /etc/caddy/auth and this
        # user's own group for the caddy group. The hash is synthetic.
        folder=self.root/'auth';folder.mkdir(mode=0o750,exist_ok=True)
        path=folder/'notes.hash';path.unlink(missing_ok=True)
        path.write_bytes(('$2a$14$'+'x'*53+'\n').encode() if content is None else content)
        os.chown(path,-1,os.getegid());path.chmod(0o640)
        patcher=patch.dict(globals(),LOGIN_DIR=str(folder),caddy_group=os.getegid);patcher.start();self.addCleanup(patcher.stop)
        return path
    def login_block(self,path,redirect='',options=''):
        return ('    # BEGIN swamp-caddy notes\n    @swamp_notes host notes.example.com\n    handle @swamp_notes {\n'
            '        @outside_notes not remote_ip 192.0.2.0/24\n        route {\n'
            '            respond @outside_notes "Forbidden" 403\n'
            '            basic_auth {\n                owner {file.'+str(path)+'}\n            }\n'+redirect+
            '            reverse_proxy 192.0.2.20:8000 {\n                header_up -Authorization\n'+options+
            '            }\n        }\n    }\n    # END swamp-caddy notes\n')
    def test_login_exact_block_and_round_trip(self):
        path=self.login_fixture();self.p.update(action='apply',basicAuth={'username':'owner','hashFile':str(path)})
        r=transaction(self.p);self.assertEqual(r['route'],self.login_block(path))
        self.assertNotIn('xxxx',json.dumps(r));self.assertNotIn(b'xxxx',self.path.read_bytes())
        self.assertEqual(self.path.read_bytes().replace(r['route'].encode(),b''),self.original)
        self.p['expectedSha256']=r['afterSha256'];self.assertFalse(transaction(self.p)['changed'])
        # With a redirect the login still comes first, and streaming is added.
        self.p.update(rootRedirect='/dashboard',streamResponses=True);r=transaction(self.p)
        redirect=''.join('    '+line+'\n' for line in render_redirect('notes',['192.0.2.0/24'],'/dashboard'))
        self.assertEqual(r['route'],self.login_block(path,redirect,'                flush_interval -1\n'))
        self.p['expectedSha256']=r['afterSha256'];self.assertFalse(transaction(self.p)['changed'])
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain','expectedSha256']}
        transaction(dict(p,action='remove'));self.assertEqual(self.path.read_bytes(),self.original)
    def test_every_option_combination_reparses(self):
        path=self.login_fixture();login=('owner',str(path))
        for scheme,ca in [('http',None),('https','/etc/caddy/trust/example-root-ca.pem')]:
            for redirect in [None,'/notes.example.com']:
                for auth in [None,login]:
                    for stream in [False,True]:
                        block=render_block('other','other.example.com','192.0.2.20:8000',['192.0.2.0/24'],scheme,ca,redirect,auth,stream)
                        text='*.example.com {\n'+block+'}\n'
                        self.assertEqual(managed_blocks(text).keys(),{'other'})
                        self.assertNotIn('notes.example.com',host_scan_text(text))
    def test_login_refuses_bad_files_without_printing_them(self):
        good=b'$2a$14$'+b'x'*53
        def refused(pattern):
            for action in ['plan','apply']:
                with self.assertRaisesRegex(LoginError,pattern) as caught: transaction(dict(self.p,action=action))
                self.assertNotIn('xxx',str(caught.exception));self.assertNotIn('SENTINEL',str(caught.exception))
                self.assertIn('Site notes.example.com: ',str(caught.exception))
            self.assertEqual(self.path.read_bytes(),self.original)
        path=self.login_fixture();self.p['basicAuth']={'username':'owner','hashFile':str(path)}
        for content in [b'',b'\n',b'SENTINEL',b'cGFzc3dvcmQ=',b'$SENTINEL',good[:-1],good+b'x',good+b'\n\n',good+b' ',b' '+good,
                        good+b'\n'+good,b'owner '+good,b'{env.SENTINEL}',good.replace(b'$14$',b'$04$'),good.replace(b'$14$',b'$31$'),
                        b'$argon2id$v=19$m=47104,t=1,p=1$SENTINEL$SENTINEL',good+b'\r\n',b'\xff'*60,good*3]:
            self.login_fixture(content);refused('exactly one bcrypt hash')
        for content in [good,good+b'\n',b'$2y$10$'+b'x'*53,b'$2b$16$'+b'x'*53]:
            self.login_fixture(content);self.assertTrue(transaction(dict(self.p,action='plan'))['validated'])
        for mode in [0o644,0o660,0o600,0o400,0o641,0o750]:
            path.chmod(mode);refused('must be owned|must exist')
        path.chmod(0o640)
        with patch.dict(globals(),caddy_group=lambda:os.getegid()+1): refused('group caddy')
        path.parent.chmod(0o770);refused('must exist');path.parent.chmod(0o750)
        real=path.with_name('real.hash');path.rename(real);refused('must exist')
        path.symlink_to(real);refused('must exist');path.unlink()
        path.mkdir();refused('must exist');path.rmdir()
        os.mkfifo(path,0o640);refused('must exist');path.unlink()
        moved=self.root/'elsewhere';path.parent.rename(moved);real=moved/'real.hash';real.rename(moved/'notes.hash')
        path.parent.symlink_to(moved,target_is_directory=True);refused('must exist')
    def test_every_retained_login_is_checked(self):
        path=self.login_fixture();login={'username':'owner','hashFile':str(path)}
        fields=['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']
        # The login site sits below and above the plain one, so order is irrelevant.
        for first,second in [('notes','other'),('other','notes')]:
            self.path.write_bytes(self.original);path=self.login_fixture()
            routes={'notes':dict(self.p,basicAuth=login),'other':dict(self.p,name='other',hostname='other.example.com')}
            for name in [first,second]: transaction(dict(routes[name],action='apply',expectedSha256=digest(self.path.read_bytes())))
            installed=self.path.read_bytes();expected=digest(installed)
            reloads=self.root/'reloads';reloads.unlink(missing_ok=True)
            self.systemctl.write_text('#!/bin/sh\nif [ "$1" = is-active ]; then echo active; else echo x >>"'+str(reloads)+'"; fi\n')
            def breakage():
                yield lambda:path.chmod(0o644)
                yield lambda:path.write_bytes(b'SENTINEL')
                yield lambda:path.write_bytes(b'')
                yield lambda:path.unlink()
            for damage in breakage():
                self.login_fixture();damage()
                for action in ['plan','apply','remove']:
                    p=dict(routes['other'],action=action,expectedSha256=expected)
                    if action=='remove': p=dict({k:p[k] for k in fields},action=action,expectedSha256=expected)
                    with self.assertRaisesRegex(LoginError,'^Site notes.example.com: Login hash file') as caught: transaction(p)
                    self.assertNotIn('SENTINEL',str(caught.exception))
                self.assertEqual(self.path.read_bytes(),installed);self.assertFalse(reloads.exists())
                # The way out: the broken site itself can still be removed.
                out=transaction(dict({k:routes['notes'][k] for k in fields},action='remove',expectedSha256=expected))
                self.assertTrue(out['changed']);self.assertEqual(managed_blocks(self.path.read_text()).keys(),{'other'})
                self.path.write_bytes(installed);reloads.unlink()
            self.login_fixture();self.assertTrue(transaction(dict(routes['other'],action='plan',expectedSha256=expected))['validated'])
    def test_failed_reload_keeps_the_login_block(self):
        path=self.login_fixture();self.p.update(action='apply',basicAuth={'username':'owner','hashFile':str(path)})
        transaction(self.p);installed=self.path.read_bytes();self.p.update(streamResponses=True,expectedSha256=digest(installed))
        (self.root/'fail').touch()
        with self.assertRaisesRegex(RuntimeError,'restored and reloaded'): transaction(self.p)
        self.assertEqual(self.path.read_bytes(),installed)
    def test_no_reload_can_read_a_bad_login_file_after_a_failure(self):
        # The removed site's file is not checked up front. A first reload that
        # times out can still read the live path at any later moment.
        real=bounded_process;replace=os.replace;path=self.login_fixture()
        self.p.update(action='apply',basicAuth={'username':'owner','hashFile':str(path)})
        transaction(self.p);installed=self.path.read_bytes()
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']}
        p.update(action='remove',expectedSha256=digest(installed))
        dropped=dict(self.p,expectedSha256=digest(installed));del dropped['basicAuth']
        def attempt(payload,first,damaged):
            reloads=[]
            def late_reload():
                if reloads: check_logins(self.path.read_text())
            def process(argv,**kw):
                if argv[1]=='reload':
                    reloads.append(self.path.read_bytes());late_reload()
                    if len(reloads)==1 and first=='timeout': raise RuntimeError('Command deadline exceeded; diagnostics withheld')
                    if len(reloads)==1 and first=='refused': return subprocess.CompletedProcess(argv,1,b'',b'')
                if argv[1]=='is-active' and len(reloads)==1 and first=='inactive': return subprocess.CompletedProcess(argv,3,b'failed\n',b'')
                return real(argv,**kw)
            def watched(source,target):
                late_reload();replace(source,target);late_reload()
            with patch.dict(globals(),bounded_process=process),patch.object(os,'replace',watched):
                with self.assertRaises(RuntimeError) as caught: transaction(payload)
            late_reload()
            # Bad file: the candidate stays, one reload. Good file: full rollback.
            self.assertEqual(self.path.read_bytes(),reloads[0] if damaged else installed)
            self.assertEqual(len(reloads),1 if damaged else 2);self.assertNotEqual(reloads[0],installed)
            return caught.exception
        for payload in [p,dropped]:
            for first in ['refused','timeout','inactive']:
                self.login_fixture()
                self.assertIn('restored and reloaded',str(attempt(payload,first,False)))
                for damage in [lambda:path.chmod(0o660),lambda:path.write_bytes(b'SENTINEL'),path.unlink]:
                    self.login_fixture();damage();error=attempt(payload,first,True)
                    self.assertIsInstance(error,LoginError);self.assertNotIn('SENTINEL',str(error))
                    self.assertRegex(str(error),'^Site notes.example.com: Login hash file')
                    self.assertIn('What Caddy runs now is unknown',str(error))
                    backup=re.search(r'the earlier one is in (\S+)\. ',str(error))[1];self.assertEqual(pathlib.Path(backup).read_bytes(),installed)
                    # The same operation again changes nothing on disk but really reloads.
                    left=self.path.read_bytes();count=[]
                    def counting(argv,**kw):
                        if argv[1]=='reload': count.append(self.path.read_bytes())
                        return real(argv,**kw)
                    again=dict(payload,expectedSha256=digest(left))
                    self.assertEqual(transaction(dict(again,action='inspect'))['beforeSha256'],digest(left))
                    with patch.dict(globals(),bounded_process=counting):
                        self.assertTrue(transaction(dict(dropped,action='plan',expectedSha256=digest(left)))['validated']);self.assertEqual(count,[])
                        out=transaction(again)
                    self.assertFalse(out['changed']);self.assertTrue(out['validated']);self.assertEqual(count,[left])
                    self.path.write_bytes(installed)
    def test_candidate_size_limit(self):
        block=len(transaction(self.p)['route'].encode());limit=1048576
        def pad(size):
            body=self.original+b'# '+b'x'*(size-len(self.original)-3)+b'\n';self.assertEqual(len(body),size)
            self.path.write_bytes(body);return body
        p={k:self.p[k] for k in ['requestId','configPath','caddyBinary','systemctlBinary','name','hostname','wildcardDomain']}
        over=pad(limit-block+1);self.p['expectedSha256']=digest(over)
        for action in ['plan','apply']:
            with self.assertRaisesRegex(RuntimeError,'would exceed the 1 MiB'): transaction(dict(self.p,action=action))
            self.assertEqual(self.path.read_bytes(),over);self.assertFalse((self.root/'.swamp-caddy-backups').exists())
        exact=pad(limit-block);self.p['expectedSha256']=digest(exact)
        self.assertTrue(transaction(self.p)['validated']);transaction(dict(self.p,action='apply'))
        full=self.path.read_bytes();self.assertEqual(len(full),limit)
        # Inspect and remove still work on a file exactly at the limit.
        self.assertEqual(transaction(dict(self.p,action='inspect'))['beforeSha256'],digest(full))
        self.assertTrue(transaction(dict(p,action='remove',expectedSha256=digest(full)))['changed']);self.assertEqual(self.path.read_bytes(),exact)
        at=pad(limit);self.assertFalse(transaction(dict(p,action='remove',expectedSha256=digest(at)))['changed'])
    def test_scoped_and_non_plain_networks_are_refused(self):
        bad=['2001:db8::%{env.X}/64','2001:db8::%{$X}/64','2001:db8::%eth0/64','fe80::%a b/64','192.0.2.0/255.255.255.0','192.0.2.0','192.0.2.0/24 ','{env.X}','']
        for cidr in bad:
            for networks in [[cidr],['192.0.2.0/24',cidr]]:
                with self.assertRaisesRegex(RuntimeError,'plain CIDRs'): transaction(dict(self.p,allowedCidrs=networks))
        self.assertEqual(self.path.read_bytes(),self.original)
    def test_retained_block_fields_pass_the_new_route_patterns(self):
        # Each block is exactly what render_block writes for the bad value, so
        # only the field patterns, not the re-render, can refuse it.
        good=dict(name='other',host='other.example.com',upstream='192.0.2.20:8000',networks=['192.0.2.0/24'],scheme='https',ca='/etc/caddy/trust/ca.pem',
            redirect='/dashboard',login=('owner','/etc/caddy/auth/notes.hash'),stream=True)
        def text(**bad): return '*.example.com {\n'+render_block(**dict(good,**bad))+'}\n'
        self.assertEqual(managed_blocks(text()).keys(),{'other'})
        for bad in [dict(networks=['2001:db8::%{env.X}/64']),dict(networks=['2001:db8::%{$X}/64']),dict(networks=['192.0.2.0/24','2001:db8::%eth0/64']),
                    dict(host='{env.X}.example.com'),dict(host='-x.example.com'),dict(host='.example.com'),
                    dict(upstream='{env.X}:80'),dict(upstream='192.0.2.20:0'),dict(upstream='192.0.2.20:99999'),dict(upstream='[2001:db8::1%{env.X}]:80'),
                    dict(ca='{env.X}'),dict(ca='/etc/caddy/trust/{env.X}.pem'),dict(ca='/etc/caddy/trust/../ca.pem'),dict(ca='/tmp/ca.pem'),
                    dict(redirect='/{env.X}'),dict(redirect='//x'),dict(login=('{env.X}',good['login'][1])),dict(login=('a.b',good['login'][1])),
                    dict(login=('owner','/etc/caddy/auth/{env.X}.hash')),dict(login=('owner','/etc/passwd'))]:
            with self.assertRaisesRegex(RuntimeError,'Malformed managed markers',msg=str(bad)): managed_blocks(text(**bad))
    def test_login_refuses_bad_fields(self):
        path=self.login_fixture();good={'username':'owner','hashFile':str(path)};folder=str(path.parent)
        for value in [None,'',[],{},True,{'username':'owner'},{'hashFile':str(path)},dict(good,password='SENTINEL'),
                      dict(good,username=''),dict(good,username='a b'),dict(good,username='a\n'),dict(good,username='{env.X}'),dict(good,username='a:b'),
                      dict(good,username='notes.example.com'),dict(good,username='x'*33),dict(good,username=1),dict(good,hashFile=None),
                      *[dict(good,hashFile=v) for v in ['notes.hash','/etc/passwd',folder+'/../auth/notes.hash',folder+'/sub/notes.hash',folder+'//notes.hash',
                        folder+'/notes.txt',folder+'/.hash',folder+'/notes.hash\n',folder+'/a b.hash',folder+'/a}.hash',folder+'x/notes.hash','$2a$14$'+'x'*53]]]:
            with self.assertRaises(LoginError) as caught: transaction(dict(self.p,basicAuth=value))
            self.assertNotIn('SENTINEL',str(caught.exception));self.assertNotIn('xxx',str(caught.exception))
        for value in [None,0,1,'true',[],{}]:
            with self.assertRaisesRegex(RuntimeError,'true or false'): transaction(dict(self.p,streamResponses=value))
        self.assertEqual(self.path.read_bytes(),self.original)
        with patch.object(grp,'getgrnam',side_effect=KeyError('caddy')):
            with self.assertRaisesRegex(LoginError,'caddy group'): self.real_caddy_group()
    real_caddy_group=staticmethod(caddy_group)
    def test_login_tampered_block_is_not_owned(self):
        path=self.login_fixture();self.p.update(action='apply',streamResponses=True,rootRedirect='/dashboard',basicAuth={'username':'owner','hashFile':str(path)})
        transaction(self.p);installed=self.path.read_bytes()
        auth=b'            basic_auth {\n                owner {file.'+str(path).encode()+b'}\n            }\n'
        for old,new in [(auth,b''),(b'                owner {file.',b'                guest x\n                owner {file.'),
                        (b'                header_up -Authorization\n',b''),(b'flush_interval -1',b'flush_interval 5s'),
                        (b'basic_auth {',b'basic_auth /x {'),(b'        route {\n',b'        handle {\n'),(b'notes.hash}',b'../x.hash}'),
                        (b'            respond @outside_notes "Forbidden" 403\n',b'')]:
            tampered=installed.replace(old,new);self.assertNotEqual(tampered,installed)
            self.path.write_bytes(tampered);self.p['expectedSha256']=digest(tampered)
            with self.assertRaisesRegex(RuntimeError,'Malformed managed markers'):transaction(self.p)
            self.assertEqual(self.path.read_bytes(),tampered)
    def test_streaming_alone_and_explicit_false(self):
        self.p['action']='apply';r=transaction(self.p);plain=self.path.read_bytes()
        self.p.update(streamResponses=False,expectedSha256=digest(plain));self.assertFalse(transaction(self.p)['changed'])
        self.p['streamResponses']=True;r=transaction(self.p)
        self.assertEqual(r['route'].encode(),plain[plain.index(b'    # BEGIN'):plain.index(b'    # END')].replace(
            b'reverse_proxy 192.0.2.20:8000\n',b'reverse_proxy 192.0.2.20:8000 {\n            flush_interval -1\n        }\n')+b'    # END swamp-caddy notes\n')
        self.p['expectedSha256']=r['afterSha256'];self.assertFalse(transaction(self.p)['changed'])
        del self.p['streamResponses'];transaction(self.p);self.assertEqual(self.path.read_bytes(),plain)
OLD_RENDER_BLOCK=r'''
def render_block(name,host,upstream,networks,scheme='http',ca=None):
    proxy=['        reverse_proxy '+upstream]
    if scheme=='https':
        proxy=['        reverse_proxy https://'+upstream+' {',
            '            transport http {','                tls_trust_pool file '+ca,
            '            }','        }']
    return '\n'.join(['    # BEGIN swamp-caddy '+name,'    @swamp_'+name+' host '+host,'    handle @swamp_'+name+' {',
        '        @outside_'+name+' not remote_ip '+' '.join(networks),
        '        respond @outside_'+name+' "Forbidden" 403']+proxy+['    }','    # END swamp-caddy '+name])+'\n'
'''
unittest.main(argv=['test'],verbosity=2)
`;
  const output = await new Deno.Command("python3", {
    args: ["-c", driver + tests],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!output.success) throw new Error(new TextDecoder().decode(output.stderr));
  console.log(new TextDecoder().decode(output.stderr));
});

Deno.test("the committed helper is exactly the transaction plus its entry point", async () => {
  const onDisk = await Deno.readTextFile(
    new URL("./swamp-caddy.py", import.meta.url),
  );
  assertEquals(onDisk, helperSource);
  assertEquals((await helperDigest()).length, 64);
});

Deno.test("the helper refuses to run unprivileged and refuses caller-supplied paths", async () => {
  const run = async (payload: string) => {
    const p = await new Deno.Command("python3", {
      args: ["-c", helperSource],
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const w = p.stdin.getWriter();
    await w.write(new TextEncoder().encode(payload));
    await w.close();
    const out = await p.output();
    return { code: out.code, text: new TextDecoder().decode(out.stdout) };
  };
  // Not root here, so every call must stop at the root check before reading anything.
  const r = await run(JSON.stringify({ action: "inspect", requestId: "abc" }));
  assertEquals(r.code, 3);
  assertStringIncludes(r.text, "must run as root");
});

Deno.test("the wrapper never elevates itself and pins the helper digest", () => {
  const s = wrapperScript("/usr/local/sbin/swamp-caddy", ["a".repeat(64)], {
    action: "inspect",
    requestId: "x",
  });
  assertStringIncludes(s, "['/usr/bin/sudo','-n',helper]");
  assertStringIncludes(s, 'accepted=["' + "a".repeat(64) + '"]');
  assertStringIncludes(s, "not a pinned compatible version");
  assertEquals(s.includes("sudo=true"), false);
  for (const bad of [[], ["A".repeat(64)], ["a".repeat(63)], ["x"]]) {
    assertThrows(() => wrapperScript("/usr/local/sbin/swamp-caddy", bad, {}));
  }
});

Deno.test("the previous helper is accepted only for payloads without the new keys", async () => {
  const current = await helperDigest();
  assertEquals(current === PREVIOUS_HELPER_SHA256, false);
  assertEquals(await acceptedDigests({ action: "inspect" }), [
    current,
    PREVIOUS_HELPER_SHA256,
  ]);
  assertEquals(await acceptedDigests({ action: "plan", name: "notes" }), [
    current,
    PREVIOUS_HELPER_SHA256,
  ]);
  // The 2026.12.08.1 helper knows rootRedirect.
  assertEquals(
    await acceptedDigests({ action: "apply", rootRedirect: "/dashboard" }),
    [current, PREVIOUS_HELPER_SHA256],
  );
  for (
    const added of [
      { basicAuth: {} },
      { streamResponses: true },
      { streamResponses: false },
    ]
  ) {
    assertEquals(await acceptedDigests({ action: "apply", ...added }), [
      current,
    ]);
  }
  // Run the real wrapper against local fake helpers: the digest check runs
  // before sudo, so a refused helper never reaches the privileged step.
  const root = await Deno.makeTempDir({
    dir: decodeURIComponent(new URL(".", import.meta.url).pathname),
  });
  try {
    const helper = root + "/swamp-caddy";
    const wrapper = async (bytes: string, accepted: string[]) => {
      await Deno.writeTextFile(helper, bytes);
      await Deno.chmod(helper, 0o755);
      const script = wrapperScript(helper, accepted, { action: "inspect" })
        // A disposable fixture is owned by the test user, not root.
        .replace("meta.st_uid!=0 or ", "")
        .replace("protected_path(helper,'executable')", "pass")
        .replace("['/usr/bin/sudo','-n',helper]", "[helper]");
      const out = await new Deno.Command("python3", {
        args: ["-c", script],
        stdout: "piped",
        stderr: "piped",
      }).output();
      return { code: out.code, text: new TextDecoder().decode(out.stdout) };
    };
    const fake = "#!/bin/sh\necho '{\"ran\":true}'\n";
    const digest = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(fake)),
      ),
    ).map((b) => b.toString(16).padStart(2, "0")).join("");
    assertEquals(
      (await wrapper(fake, [current, digest])).text.trim(),
      '{"ran":true}',
    );
    const refused = await wrapper(fake, [current]);
    assertEquals(refused.code, 4);
    assertStringIncludes(refused.text, "install helper " + current + " first");
    assertEquals(refused.text.includes("ran"), false);
  } finally {
    await Deno.remove(root, { recursive: true });
  }
});

Deno.test("routes without rootRedirect omit the key and render exactly as the 2026.10.15.1 helper", async () => {
  // Invariants (a) and (b) that make the previous helper safe to drive.
  const routes = [
    {
      name: "notes",
      hostname: "notes.example.com",
      wildcardDomain: "example.com",
      upstream: "192.0.2.20:8000",
      upstreamScheme: "http",
      allowedCidrs: ["192.0.2.0/24", "2001:0DB8::/64"],
      expectedSha256: "a".repeat(64),
    },
    {
      name: "tls_site",
      hostname: "tls-site.example.com",
      wildcardDomain: "example.com",
      upstream: "[2001:db8::20]:8443",
      upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
      allowedCidrs: ["198.51.100.0/24"],
      expectedSha256: "a".repeat(64),
    },
  ];
  const old = String.raw`
def render_block(name,host,upstream,networks,scheme='http',ca=None):
    proxy=['        reverse_proxy '+upstream]
    if scheme=='https':
        proxy=['        reverse_proxy https://'+upstream+' {',
            '            transport http {','                tls_trust_pool file '+ca,
            '            }','        }']
    return '\n'.join(['    # BEGIN swamp-caddy '+name,'    @swamp_'+name+' host '+host,'    handle @swamp_'+name+' {',
        '        @outside_'+name+' not remote_ip '+' '.join(networks),
        '        respond @outside_'+name+' "Forbidden" 403']+proxy+['    }','    # END swamp-caddy '+name])+'\n'
import json,sys
routes=json.loads(sys.argv[1])
print(json.dumps([render_block(r['name'],r['hostname'],r['upstream'],client_networks(r['allowedCidrs']),r['upstreamScheme'],r.get('upstreamCaFile')) for r in routes]))
`;
  const parsed = routes.map((route) => Route.parse(route));
  for (const route of parsed) {
    assertEquals(Object.hasOwn(route, "rootRedirect"), false);
    assertEquals(
      Object.hasOwn(Route.strip().parse(route), "rootRedirect"),
      false,
    );
  }
  assertEquals(
    Route.safeParse({ ...routes[0], rootRedirect: null }).success,
    false,
  );
  const out = await new Deno.Command("python3", {
    args: ["-c", driver + old, JSON.stringify(parsed)],
    stdout: "piped",
  }).output();
  const previous: string[] = JSON.parse(new TextDecoder().decode(out.stdout));
  assertEquals(previous.length, 2);
  assertEquals(parsed.map((route) => expectedRoute(route)), previous);
});

Deno.test("routes without the new keys render exactly as the 2026.12.08.1 helper", async () => {
  // Literal output of the released 2026.12.08.1 helper. Never regenerate this
  // from current code: http, http + redirect, https, https + redirect.
  const frozen = [
    `    # BEGIN swamp-caddy notes
    @swamp_notes host notes.example.com
    handle @swamp_notes {
        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64
        respond @outside_notes "Forbidden" 403
        reverse_proxy 192.0.2.20:8000
    }
    # END swamp-caddy notes
`,
    `    # BEGIN swamp-caddy notes
    @swamp_notes host notes.example.com
    handle @swamp_notes {
        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64
        respond @outside_notes "Forbidden" 403
        @root_notes {
            path /
            method GET
            header Accept *text/html*
            not header Upgrade *
            remote_ip 192.0.2.0/24 2001:db8::/64
        }
        redir @root_notes /dashboard 302
        reverse_proxy 192.0.2.20:8000
    }
    # END swamp-caddy notes
`,
    `    # BEGIN swamp-caddy notes
    @swamp_notes host notes.example.com
    handle @swamp_notes {
        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64
        respond @outside_notes "Forbidden" 403
        reverse_proxy https://192.0.2.20:8000 {
            transport http {
                tls_trust_pool file /etc/caddy/trust/example-root-ca.pem
            }
        }
    }
    # END swamp-caddy notes
`,
    `    # BEGIN swamp-caddy notes
    @swamp_notes host notes.example.com
    handle @swamp_notes {
        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64
        respond @outside_notes "Forbidden" 403
        @root_notes {
            path /
            method GET
            header Accept *text/html*
            not header Upgrade *
            remote_ip 192.0.2.0/24 2001:db8::/64
        }
        redir @root_notes /dashboard 302
        reverse_proxy https://192.0.2.20:8000 {
            transport http {
                tls_trust_pool file /etc/caddy/trust/example-root-ca.pem
            }
        }
    }
    # END swamp-caddy notes
`,
  ];
  const py = String.raw`
print(json.dumps([render_block(r['name'],r['hostname'],r['upstream'],client_networks(r['allowedCidrs']),r['upstreamScheme'],r.get('upstreamCaFile'),r.get('rootRedirect'))
    for r in json.loads(sys.argv[1])]))
`;
  const base = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    allowedCidrs: ["192.0.2.0/24", "2001:0DB8::/64"],
    expectedSha256: "a".repeat(64),
  };
  const http = { ...base, upstreamScheme: "http" };
  const https = {
    ...base,
    upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
  };
  const routes = [http, https].flatMap((route) => [
    Route.parse(route),
    Route.parse({ ...route, rootRedirect: "/dashboard" }),
  ]);
  const out = await new Deno.Command("python3", {
    args: ["-c", driver + py, JSON.stringify(routes)],
    stdout: "piped",
  }).output();
  assertEquals(JSON.parse(new TextDecoder().decode(out.stdout)), frozen);
  assertEquals(routes.map((route) => expectedRoute(route)), frozen);
  for (const route of routes) {
    assertEquals(Object.hasOwn(route, "basicAuth"), false);
    assertEquals(Object.hasOwn(route, "streamResponses"), false);
  }
});

Deno.test("basicAuth and streamResponses are closed and render the same block as the helper", async () => {
  const base = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    allowedCidrs: ["192.0.2.0/24", "2001:db8::/64"],
    expectedSha256: "a".repeat(64),
  };
  const http = { ...base, upstreamScheme: "http" };
  const https = {
    ...base,
    upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
  };
  const basicAuth = {
    username: "owner",
    hashFile: "/etc/caddy/auth/notes.hash",
  };
  for (
    const bad of [
      null,
      {},
      "owner",
      { username: "owner" },
      { hashFile: basicAuth.hashFile },
      { ...basicAuth, password: "x" },
      { ...basicAuth, username: "a b" },
      { ...basicAuth, username: "a:b" },
      { ...basicAuth, username: "{env.X}" },
      { ...basicAuth, username: "notes.example.com" },
      { ...basicAuth, username: "" },
      { ...basicAuth, hashFile: "/etc/caddy/auth/../notes.hash" },
      { ...basicAuth, hashFile: "/etc/caddy/auth/sub/notes.hash" },
      { ...basicAuth, hashFile: "/etc/caddy/auth/notes.txt" },
      { ...basicAuth, hashFile: "/etc/caddy/auth/notes.hash\n" },
      { ...basicAuth, hashFile: "/etc/passwd" },
      { ...basicAuth, hashFile: "$2a$14$" + "x".repeat(53) },
    ]
  ) {
    for (const schema of [Route, Route.strip()]) {
      assertEquals(
        schema.safeParse({ ...http, basicAuth: bad }).success,
        false,
        JSON.stringify(bad),
      );
    }
  }
  for (const bad of [null, "true", 1]) {
    assertEquals(
      Route.safeParse({ ...http, streamResponses: bad }).success,
      false,
    );
  }
  const routes = [http, https].flatMap((route) =>
    [undefined, "/dashboard"].flatMap((rootRedirect) =>
      [undefined, basicAuth].flatMap((login) =>
        [undefined, false, true].map((streamResponses) =>
          Route.parse({
            ...route,
            ...(rootRedirect ? { rootRedirect } : {}),
            ...(login ? { basicAuth: login } : {}),
            ...(streamResponses === undefined ? {} : { streamResponses }),
          })
        )
      )
    )
  );
  const py = String.raw`
print(json.dumps([render_block(r['name'],r['hostname'],r['upstream'],client_networks(r['allowedCidrs']),r['upstreamScheme'],r.get('upstreamCaFile'),r.get('rootRedirect'),
    basic_auth(r['basicAuth']) if 'basicAuth' in r else None,r.get('streamResponses',False)) for r in json.loads(sys.argv[1])]))
`;
  const out = await new Deno.Command("python3", {
    args: ["-c", driver + py, JSON.stringify(routes)],
    stdout: "piped",
  }).output();
  const rendered = JSON.parse(new TextDecoder().decode(out.stdout));
  assertEquals(rendered.length, 24);
  assertEquals(routes.map((route) => expectedRoute(route)), rendered);
  assertEquals(
    expectedRoute(
      Route.parse({
        ...http,
        rootRedirect: "/dashboard",
        basicAuth,
        streamResponses: true,
      }),
    ),
    [
      "    # BEGIN swamp-caddy notes",
      "    @swamp_notes host notes.example.com",
      "    handle @swamp_notes {",
      "        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64",
      "        route {",
      '            respond @outside_notes "Forbidden" 403',
      "            basic_auth {",
      "                owner {file./etc/caddy/auth/notes.hash}",
      "            }",
      "            @root_notes {",
      "                path /",
      "                method GET",
      "                header Accept *text/html*",
      "                not header Upgrade *",
      "                remote_ip 192.0.2.0/24 2001:db8::/64",
      "            }",
      "            redir @root_notes /dashboard 302",
      "            reverse_proxy 192.0.2.20:8000 {",
      "                header_up -Authorization",
      "                flush_interval -1",
      "            }",
      "        }",
      "    }",
      "    # END swamp-caddy notes",
      "",
    ].join("\n"),
  );
});

Deno.test("rootRedirect is optional, local-path only, and renders the same block as the helper", async () => {
  const base = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    upstreamScheme: "http",
    allowedCidrs: ["192.0.2.0/24", "2001:db8::/64"],
    expectedSha256: "a".repeat(64),
  };
  for (
    const good of ["/dashboard", "/apps/x", "/.well-known", "/a.b/c..d", "/..."]
  ) {
    assertEquals(
      Route.parse({ ...base, rootRedirect: good }).rootRedirect,
      good,
    );
  }
  for (
    const bad of [
      "/",
      "//other.example.com",
      "https://other.example.com",
      "dashboard",
      "/a b",
      "/a\nrespond 200",
      "/{query}",
      "/a?b",
      "/a#b",
      "/a//b",
      "/a/",
      "/.",
      "/..",
      "/./a",
      "/../a",
      "/dashboard/..",
      "/a/./b",
      "/a/../b",
      "/" + "a".repeat(128),
      "",
    ]
  ) {
    assertEquals(
      Route.safeParse({ ...base, rootRedirect: bad }).success,
      false,
      bad,
    );
  }
  const py = String.raw`
import json
print(json.dumps([render_block('notes','notes.example.com','192.0.2.20:8000',['192.0.2.0/24','2001:db8::/64'],'http',None,'/dashboard'),
                  render_block('notes','notes.example.com','192.0.2.20:8000',['192.0.2.0/24','2001:db8::/64'])]))
`;
  const out = await new Deno.Command("python3", {
    args: ["-c", driver + py],
    stdout: "piped",
  }).output();
  const [withRedirect, without] = JSON.parse(
    new TextDecoder().decode(out.stdout),
  );
  const block = [
    "    # BEGIN swamp-caddy notes",
    "    @swamp_notes host notes.example.com",
    "    handle @swamp_notes {",
    "        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64",
    '        respond @outside_notes "Forbidden" 403',
    "        @root_notes {",
    "            path /",
    "            method GET",
    "            header Accept *text/html*",
    "            not header Upgrade *",
    "            remote_ip 192.0.2.0/24 2001:db8::/64",
    "        }",
    "        redir @root_notes /dashboard 302",
    "        reverse_proxy 192.0.2.20:8000",
    "    }",
    "    # END swamp-caddy notes",
    "",
  ].join("\n");
  assertEquals(withRedirect, block);
  assertEquals(
    expectedRoute(Route.parse({ ...base, rootRedirect: "/dashboard" })),
    block,
  );
  assertStringIncludes(without, "reverse_proxy 192.0.2.20:8000");
  assertEquals(without.includes("redir"), false);
});

Deno.test("inspect accepts only correlated current-invocation SSH evidence", async () => {
  const requestId = "00000000-0000-4000-8000-000000000001";
  const modelId = "00000000-0000-4000-8000-000000000002";
  const target = {
    definition: { id: modelId, name: "YOUR_SSH_MODEL" },
    type: { normalized: "@swamp/ssh" },
  };
  const result = {
    requestId,
    action: "inspect",
    beforeSha256: "a".repeat(64),
    afterSha256: "a".repeat(64),
    changed: false,
    validated: false,
    serviceActive: false,
    backupPath: null,
    route: null,
  };
  const resource = {
    kind: "resource",
    specName: "runResult",
    name: "run-script-YOUR_HOST",
    version: 7,
    size: 1200,
    ...handleFields(modelId),
    attributes: {
      ...runFields,
      host: "YOUR_HOST",
      method: "script",
      exitCode: 0,
      signal: null,
      stdout: JSON.stringify(result),
    },
  };
  const writes: Record<string, unknown>[] = [];
  const ctx: Parameters<typeof model.methods.inspect.execute>[1] = {
    globalArgs: { sshModel: "YOUR_SSH_MODEL", host: "YOUR_HOST" },
    signal: new AbortController().signal,
    logger: { info: () => {} },
    definitionRepository: {
      findByNameGlobal: (name) =>
        Promise.resolve(name === "YOUR_SSH_MODEL" ? target : null),
      findAllByIdGlobal: () => Promise.resolve([target]),
    },
    runModel: (request) => {
      // This synthetic provider only serves the configured exact host and ID.
      if (
        request.definition !== modelId || request.method !== "script" ||
        request.arguments.hosts !== "name:YOUR_HOST" ||
        request.arguments.sudo !== false ||
        JSON.stringify(request.arguments.okExitCodes) !== "[0]"
      ) throw new Error("Wrong transport capability");
      return Promise.resolve({ ok: true, resources: [resource] });
    },
    writeResource: (_spec, _name, value) => {
      writes.push(value);
      return Promise.resolve({ name: "fixture-operation" });
    },
  };
  const originalRandomUUID = crypto.randomUUID;
  crypto.randomUUID = () => requestId;
  try {
    // The fixed request ID makes the script, and so its length, the same each time.
    await assertRejects(() =>
      model.methods.inspect.execute({}, {
        ...ctx,
        runModel: (request) => {
          resource.attributes.args = {
            ...runFields.args,
            scriptBytes: new TextEncoder().encode(
              String(request.arguments.script),
            ).length,
          };
          return Promise.resolve({ ok: false, error: {} });
        },
      })
    );
    await model.methods.inspect.execute({}, ctx);
    assertEquals(writes, [{
      ...result,
      transport: {
        modelId,
        host: "YOUR_HOST",
        name: "run-script-YOUR_HOST",
        version: 7,
      },
    }]);
    writes.length = 0;
    const invalidResources = [
      { ...resource, name: "run-script-OTHER_HOST" },
      { ...resource, specName: "other" },
      { ...resource, kind: "file" },
      { ...resource, version: 0 },
      { ...resource, size: 131073 },
      {
        ...resource,
        metadata: {
          ...resource.metadata,
          ownerDefinition: {
            ...resource.metadata.ownerDefinition,
            ownerRef: requestId,
          },
        },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, host: "OTHER_HOST" },
      },
      { ...resource, attributes: { ...resource.attributes, method: "exec" } },
      { ...resource, attributes: { ...resource.attributes, exitCode: 1 } },
      {
        ...resource,
        attributes: { ...resource.attributes, signal: "SIGTERM" },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, error: "PRIVATE_TEST_SENTINEL" },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, stdout: "x".repeat(16385) },
      },
      // Strict at every level: one unknown key anywhere is refused.
      { ...resource, PRIVATE_TEST_SENTINEL: "x" },
      {
        ...resource,
        metadata: { ...resource.metadata, PRIVATE_TEST_SENTINEL: "x" },
      },
      {
        ...resource,
        metadata: {
          ...resource.metadata,
          ownerDefinition: {
            ...resource.metadata.ownerDefinition,
            PRIVATE_TEST_SENTINEL: "x",
          },
        },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, PRIVATE_TEST_SENTINEL: "x" },
      },
      // A deletion marker carries lifecycle; it is not a run result.
      {
        ...resource,
        metadata: { ...resource.metadata, lifecycle: "deleted" },
      },
      // Known fields stay bounded and typed.
      {
        ...resource,
        attributes: { ...resource.attributes, transport: "telnet" },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, argv: Array(257).fill("x") },
      },
      {
        ...resource,
        attributes: { ...resource.attributes, stderr: "x".repeat(65537) },
      },
      {
        ...resource,
        tags: Object.fromEntries(
          Array.from({ length: 257 }, (_, i) => ["t" + i, "v"]),
        ),
      },
    ];
    for (
      const field of [
        "dataId",
        "tags",
        "metadata.contentType",
        "attributes.transport",
        "attributes.argv",
        "attributes.args",
      ]
    ) {
      // Fields every real handle and RunResult carry are required.
      const copy = structuredClone(resource) as Record<string, unknown>;
      const [outer, inner] = field.split(".");
      if (inner) delete (copy[outer] as Record<string, unknown>)[inner];
      else delete copy[outer];
      invalidResources.push(copy as typeof resource);
    }
    // The recorded arguments must be the ones this call sent.
    const { args } = resource.attributes;
    for (
      const wrong of [
        { ...args, interpreter: "bash" },
        { ...args, sudo: true },
        { ...args, scriptBytes: args.scriptBytes + 1 },
        { ...args, okExitCodes: [0, 1] },
        { ...args, okExitCodes: [] },
        { ...args, PRIVATE_TEST_SENTINEL: "PRIVATE_TEST_SENTINEL" },
        { ...args, interpreter: "PRIVATE_TEST_SENTINEL" },
        { ...args, okExitCodes: undefined },
      ]
    ) {
      invalidResources.push(
        {
          ...resource,
          attributes: { ...resource.attributes, args: wrong },
        } as typeof resource,
      );
    }
    for (const invalid of invalidResources) {
      const error = await assertRejects(
        () =>
          model.methods.inspect.execute({}, {
            ...ctx,
            runModel: () => Promise.resolve({ ok: true, resources: [invalid] }),
          }),
        Error,
        "invalid or mismatched",
      );
      assertStringIncludes(String(error), "inspect before retrying");
      assertEquals(String(error).includes("PRIVATE_TEST_SENTINEL"), false);
    }
    // @swamp/ssh 2026.11.26.1 flags truncated output: refused explicitly,
    // even when the kept bytes would parse, and nothing is written.
    await assertRejects(
      () =>
        model.methods.inspect.execute({}, {
          ...ctx,
          runModel: () =>
            Promise.resolve({
              ok: true,
              resources: [{
                ...resource,
                attributes: { ...resource.attributes, outputTruncated: true },
              }],
            }),
        }),
      Error,
      "SSH transport truncated the helper answer",
    );
    assertEquals(writes.length, 0);
    // The 2026.10.23.1 shape (no outputTruncated, no stderr) run inside a
    // workflow, with workflow provenance and a content digest, also passes.
    const { outputTruncated: _flag, stderr: _stderr, ...older } =
      resource.attributes;
    await model.methods.inspect.execute({}, {
      ...ctx,
      runModel: () =>
        Promise.resolve({
          ok: true,
          resources: [{
            ...resource,
            sha256: "c".repeat(64),
            metadata: {
              ...resource.metadata,
              ownerDefinition: {
                ...resource.metadata.ownerDefinition,
                workflowId: "00000000-0000-4000-8000-0000000000a1",
                workflowRunId: "00000000-0000-4000-8000-0000000000a2",
                workflowName: "YOUR_WORKFLOW",
                jobName: "caddy",
                stepName: "inspect",
                source: "step-output",
              },
            },
            attributes: older,
          }],
        }),
    });
    assertEquals(writes.length, 1);
    writes.length = 0;
    // An explicit false (2026.11.26.1) and an absent flag (earlier) both pass.
    await model.methods.inspect.execute({}, {
      ...ctx,
      runModel: () =>
        Promise.resolve({
          ok: true,
          resources: [{
            ...resource,
            attributes: { ...resource.attributes, outputTruncated: false },
          }],
        }),
    });
    assertEquals(writes.length, 1);
    writes.length = 0;
    for (
      const stdout of [
        "not JSON",
        JSON.stringify({ ...result, requestId: modelId }),
        JSON.stringify({ ...result, action: "apply" }),
        JSON.stringify({ ...result, route: "PRIVATE_TEST_SENTINEL" }),
        JSON.stringify({ ...result, backupPath: "/tmp/PRIVATE_TEST_SENTINEL" }),
        JSON.stringify({ ...result, changed: true }),
        JSON.stringify({ ...result, validated: true }),
        JSON.stringify({ ...result, afterSha256: "b".repeat(64) }),
        JSON.stringify({ ...result, PRIVATE_TEST_SENTINEL: "unexpected" }),
        JSON.stringify(result).slice(0, -1) + ',"__proto__":{}}',
        JSON.stringify({ error: "PRIVATE_TEST_SENTINEL" }),
      ]
    ) {
      const error = await assertRejects(() =>
        model.methods.inspect.execute({}, {
          ...ctx,
          runModel: () =>
            Promise.resolve({
              ok: true,
              resources: [{
                ...resource,
                attributes: { ...resource.attributes, stdout },
              }],
            }),
        })
      );
      assertEquals(String(error).includes("PRIVATE_TEST_SENTINEL"), false);
    }
    for (const resources of [[], [resource, resource]]) {
      await assertRejects(() =>
        model.methods.inspect.execute({}, {
          ...ctx,
          runModel: () => Promise.resolve({ ok: true, resources }),
        })
      );
    }
    const failed = await assertRejects(() =>
      model.methods.inspect.execute({}, {
        ...ctx,
        runModel: () =>
          Promise.resolve({
            ok: false,
            error: { message: "PRIVATE_TEST_SENTINEL" },
          }),
      })
    );
    assertEquals(String(failed).includes("PRIVATE_TEST_SENTINEL"), false);
    await assertRejects(() =>
      model.methods.inspect.execute({}, {
        ...ctx,
        definitionRepository: {
          findByNameGlobal: () =>
            Promise.resolve({
              ...target,
              definition: { ...target.definition, name: "UUID_SHADOW" },
            }),
          findAllByIdGlobal: () => Promise.resolve([target]),
        },
      })
    );
    await assertRejects(() =>
      model.methods.inspect.execute({ arbitrary: true }, ctx)
    );
    assertEquals(writes, []);
  } finally {
    crypto.randomUUID = originalRandomUUID;
  }
});

Deno.test("route schema defaults to verified HTTPS and requires explicit HTTP opt-in", () => {
  const base = {
    name: "proxy",
    hostname: "proxy.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8443",
    allowedCidrs: ["192.0.2.0/24"],
    expectedSha256: "a".repeat(64),
  };
  assertEquals(Route.safeParse(base).success, false);
  assertEquals(
    Route.parse({ ...base, upstreamScheme: "http" }).upstreamScheme,
    "http",
  );
  assertEquals(
    Route.safeParse({ ...base, upstreamScheme: "https" }).success,
    false,
  );
  assertEquals(
    Route.safeParse({
      ...base,
      upstreamScheme: "https",
      upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
    }).success,
    true,
  );
  assertEquals(
    Route.safeParse({
      ...base,
      upstreamScheme: "http",
      upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
    }).success,
    false,
  );
  assertEquals(
    Route.safeParse({
      ...base,
      upstreamScheme: "https",
      upstreamCaFile: "/tmp/ca.pem",
    }).success,
    false,
  );
  assertEquals(
    Route.parse({
      ...base,
      upstreamCaFile: "/etc/caddy/trust/example-root-ca.pem",
    }).upstreamScheme,
    "https",
  );
  for (
    const extra of [
      { allowedCidrs: ["0.0.0.0/0"] },
      { allowedCidrs: ["::/0"] },
      { allowedCidrs: ["0.0.0.0/1", "128.0.0.0/1"] },
      { allowedCidrs: ["::/1", "8000::/1"] },
      { allowedCidrs: ["192.0.2.0/24", "8000::/1", "::/1"] },
      { allowedCidrs: ["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"] },
      { allowedCidrs: ["2001:db8::/129"] },
      { allowedCidrs: Array(33).fill("192.0.2.0/24") },
      { arbitrary: "unsupported" },
    ]
  ) {
    assertEquals(
      Route.safeParse({ ...base, upstreamScheme: "http", ...extra }).success,
      false,
    );
  }
  for (
    const allowedCidrs of [
      ["0.0.0.0/1", "0.0.0.0/2", "0.0.0.0/1", "192.0.2.0/24"],
      ["8000::/1", "::/2"],
      ["0.0.0.0/1", "::/1"],
    ]
  ) {
    assertEquals(
      Route.safeParse({ ...base, upstreamScheme: "http", allowedCidrs })
        .success,
      true,
    );
  }
  fc.assert(fc.property(
    fc.integer({ min: 1, max: 4 }),
    fc.nat(),
    (prefix, holeSeed) => {
      // Equal-sized disjoint partitions independently define full coverage.
      // Removing any one leaves a real hole; overlap cannot fill that hole.
      const count = 2 ** prefix;
      for (const ipv6 of [false, true]) {
        const full = Array.from(
          { length: count },
          (_, i) =>
            ipv6
              ? (i * 65536 / count).toString(16) + "::/" + prefix
              : (i * 256 / count) + ".0.0.0/" + prefix,
        );
        const parse = (allowedCidrs: string[]) =>
          Route.safeParse({ ...base, upstreamScheme: "http", allowedCidrs })
            .success;
        assertEquals(parse(full.toReversed()), false);
        const partial = full.filter((_, i) => i !== holeSeed % count);
        assertEquals(parse([...partial, partial[0]]), true);
      }
    },
  ));
});

Deno.test("removal schema requires only exact route identity and digest", () => {
  const removal = {
    name: "retired",
    hostname: "retired.example.com",
    wildcardDomain: "example.com",
    expectedSha256: "a".repeat(64),
  };
  assertEquals(Removal.parse(removal), removal);
  assertEquals(
    Removal.safeParse({ ...removal, expectedSha256: "not-a-digest" }).success,
    false,
  );
});

Deno.test("unexpected route fields, including prototype keys, never become operational inputs", async () => {
  const valid = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "backend.example.com:8000",
    upstreamScheme: "http",
    allowedCidrs: ["192.0.2.0/24"],
    expectedSha256: "a".repeat(64),
  };
  const context = {
    globalArgs: { sshModel: "YOUR_SSH_MODEL", host: "YOUR_HOST" },
    signal: new AbortController().signal,
    logger: { info: () => {} },
    writeResource: () => Promise.resolve({}),
  };
  await fc.assert(
    fc.asyncProperty(
      fc.oneof(
        fc.constantFrom("__proto__", "constructor", "prototype"),
        fc.string({ maxLength: 100 }).filter((key) =>
          !Object.hasOwn(valid, key)
        ),
      ),
      fc.jsonValue(),
      async (key, value) => {
        const input = { ...valid };
        Object.defineProperty(input, key, { value, enumerable: true });
        await assertRejects(
          () => model.methods.plan.execute(input, context),
          Error,
          "Caddy data contains unsupported fields or values; details withheld",
        );
      },
    ),
    { numRuns: 200 },
  );
});

Deno.test("helper export reports delivered bytes, not remote service health", async () => {
  let delivered = "";
  const records: { spec: string; value: Record<string, unknown> }[] = [];
  await model.methods.helper.execute({}, {
    globalArgs: {},
    signal: new AbortController().signal,
    logger: { info: () => {} },
    createFileWriter: () => ({
      writeText: (text) => {
        delivered = text;
        return Promise.resolve({ name: "helper" });
      },
    }),
    writeResource: (spec, _name, value) => {
      records.push({ spec, value });
      return Promise.resolve({ name: "helper-digest" });
    },
  });
  const bytes = new TextEncoder().encode(delivered);
  const sha256 = [
    ...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
  ]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  assertEquals(records, [{
    spec: "helperDigest",
    value: { sha256, bytes: bytes.length },
  }]);
  assertEquals(delivered.startsWith("#!/usr/bin/python3\n"), true);
});

Deno.test("plan, apply and removal agree with the transaction and reject forged response fields", async () => {
  const root = await Deno.makeTempDir({
    dir: decodeURIComponent(new URL(".", import.meta.url).pathname),
  });
  const modelId = "00000000-0000-4000-8000-000000000002";
  const target = {
    definition: { id: modelId, name: "YOUR_SSH_MODEL" },
    type: { normalized: "@swamp/ssh" },
  };
  const stored: Record<string, unknown>[] = [];
  let version = 0;
  let tamper: Record<string, unknown> | null = null;
  let wrongArgs: Record<string, unknown> | null = null;
  const payloads: Record<string, unknown>[] = [];
  const fixture = String.raw`
import ast
request=json.load(sys.stdin);root=pathlib.Path(request['root']);path=root/'Caddyfile'
if not path.exists():
    path.write_text('*.example.com {\n    tls internal\n}\n');path.chmod(0o600)
for name,body in [('caddy',''),('systemctl','print("active")')]:
    binary=root/name;binary.write_text('#!/usr/bin/env python3\n'+body+'\n');binary.chmod(0o700)
# Inspect only a literal JSON payload; never execute the supplied wrapper.
tree=ast.parse(request['script'])
node=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='payload' for t in n.targets))
p=json.loads(ast.literal_eval(node.value.args[0]))
p.update(configPath=str(path),caddyBinary=str(root/'caddy'),systemctlBinary=str(root/'systemctl'))
# The protected hash file has its own tests; no file is read here.
validate_hash_file=lambda path:None
r=transaction(p)
if r['backupPath'] is not None: r['backupPath']='/etc/caddy/.swamp-caddy-backups/'+pathlib.Path(r['backupPath']).name
print(json.dumps(r))
`;
  const ctx: Parameters<typeof model.methods.inspect.execute>[1] = {
    globalArgs: { sshModel: "YOUR_SSH_MODEL", host: "YOUR_HOST" },
    signal: new AbortController().signal,
    logger: { info: () => {} },
    definitionRepository: {
      findByNameGlobal: (name) =>
        Promise.resolve(name === "YOUR_SSH_MODEL" ? target : null),
      findAllByIdGlobal: () => Promise.resolve([target]),
    },
    runModel: async (request) => {
      // Synthetic transport: real Python transaction and disposable local
      // commands, NOT an SSH connection, systemd service or native child run.
      const child = new Deno.Command("python3", {
        args: ["-c", driver + fixture],
        stdin: "piped",
        stdout: "piped",
        stderr: "piped",
      }).spawn();
      const writer = child.stdin.getWriter();
      const script = String(request.arguments.script);
      const literal = script.match(/^payload=json\.loads\((.*)\)$/m);
      payloads.push(JSON.parse(JSON.parse(String(literal?.[1]))));
      await writer.write(
        new TextEncoder().encode(
          JSON.stringify({ root, script }),
        ),
      );
      await writer.close();
      const output = await child.output();
      if (!output.success) {
        throw new Error(new TextDecoder().decode(output.stderr));
      }
      const result = {
        ...JSON.parse(new TextDecoder().decode(output.stdout)),
        ...tamper,
      };
      const stdout = JSON.stringify(result);
      return {
        ok: true,
        resources: [{
          kind: "resource",
          specName: "runResult",
          name: "run-script-YOUR_HOST",
          version: ++version,
          size: stdout.length,
          ...handleFields(modelId),
          attributes: {
            ...runFields,
            args: {
              ...runFields.args,
              scriptBytes: new TextEncoder().encode(script).length,
              ...wrongArgs,
            },
            host: "YOUR_HOST",
            method: "script",
            exitCode: 0,
            signal: null,
            stdout,
          },
        }],
      };
    },
    writeResource: (_spec, _name, value) => {
      stored.push(value);
      return Promise.resolve({ name: "operation" });
    },
  };
  const route = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    upstreamScheme: "http",
    allowedCidrs: [
      "192.0.2.0/24",
      "2001:0DB8:0000:0000:0000:0000:0000:0000/64",
    ],
    expectedSha256: "",
  };
  try {
    await model.methods.inspect.execute({}, ctx);
    route.expectedSha256 = String(stored.at(-1)?.beforeSha256);
    const original = await Deno.readTextFile(root + "/Caddyfile");
    await model.methods.plan.execute(route, ctx);
    assertEquals(await Deno.readTextFile(root + "/Caddyfile"), original);
    assertEquals(
      stored.at(-1)?.route,
      [
        "    # BEGIN swamp-caddy notes",
        "    @swamp_notes host notes.example.com",
        "    handle @swamp_notes {",
        "        @outside_notes not remote_ip 192.0.2.0/24 2001:db8::/64",
        '        respond @outside_notes "Forbidden" 403',
        "        reverse_proxy 192.0.2.20:8000",
        "    }",
        "    # END swamp-caddy notes",
        "",
      ].join("\n"),
    );
    const count = stored.length;
    for (
      const invalid of [
        { route: "PRIVATE_TEST_SENTINEL" },
        { beforeSha256: "b".repeat(64) },
        { validated: false },
        { serviceActive: false },
        { changed: false },
        {
          backupPath: "/etc/caddy/.swamp-caddy-backups/" + "a".repeat(64) +
            "-" + "b".repeat(32) + ".Caddyfile",
        },
        { extra: "PRIVATE_TEST_SENTINEL" },
      ]
    ) {
      tamper = invalid;
      const error = await assertRejects(() =>
        model.methods.plan.execute(route, ctx)
      );
      assertEquals(String(error).includes("PRIVATE_TEST_SENTINEL"), false);
      assertEquals(stored.length, count);
    }
    tamper = null;
    await model.methods.apply.execute(route, ctx);
    assertEquals(stored.at(-1)?.changed, true);
    assertEquals(
      (await Deno.readTextFile(root + "/Caddyfile")).includes("@swamp_notes"),
      true,
    );
    route.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.apply.execute(route, ctx);
    assertEquals(stored.at(-1)?.changed, false);
    assertEquals(stored.at(-1)?.backupPath, null);
    const removal = {
      name: route.name,
      hostname: route.hostname,
      wildcardDomain: route.wildcardDomain,
      expectedSha256: route.expectedSha256,
    };
    await model.methods.remove.execute(removal, ctx);
    assertEquals(await Deno.readTextFile(root + "/Caddyfile"), original);
    assertEquals(stored.at(-1)?.route, null);
    assertEquals(stored.at(-1)?.changed, true);
    removal.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.remove.execute(removal, ctx);
    assertEquals(stored.at(-1)?.changed, false);
    // Foreign evidence after a real change: the error says to inspect, nothing
    // is recorded, and a blind repeat with the old digest is refused.
    route.expectedSha256 = removal.expectedSha256;
    const recorded = stored.length;
    for (
      const [method, input] of [["apply", route], ["remove", removal]] as const
    ) {
      wrongArgs = { sudo: "PRIVATE_TEST_SENTINEL" };
      const refused = await assertRejects(
        () => model.methods[method].execute(input, ctx),
        Error,
        "An apply or remove may have worked: inspect before retrying",
      );
      assertEquals(String(refused).includes("PRIVATE_TEST_SENTINEL"), false);
      assertEquals(stored.length, recorded);
      wrongArgs = null;
      const text = await Deno.readTextFile(root + "/Caddyfile");
      assertEquals(text.includes("@swamp_notes"), method === "apply");
      await assertRejects(
        () => model.methods[method].execute(input, ctx),
        Error,
        "changed since",
      );
      assertEquals(await Deno.readTextFile(root + "/Caddyfile"), text);
      removal.expectedSha256 = Array.from(
        new Uint8Array(
          await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
        ),
      ).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    // rootRedirect end to end: plan, apply, then apply without it returns to
    // the plain bytes. Payloads without it never carry the key.
    assertEquals(payloads.some((p) => Object.hasOwn(p, "rootRedirect")), false);
    route.expectedSha256 = removal.expectedSha256;
    await model.methods.apply.execute(route, ctx);
    route.expectedSha256 = String(stored.at(-1)?.afterSha256);
    const plain = await Deno.readTextFile(root + "/Caddyfile");
    const redirected = { ...route, rootRedirect: "/dashboard" };
    await model.methods.plan.execute(redirected, ctx);
    assertStringIncludes(
      String(stored.at(-1)?.route),
      "        redir @root_notes /dashboard 302\n",
    );
    assertEquals(payloads.at(-1)?.rootRedirect, "/dashboard");
    assertEquals(await Deno.readTextFile(root + "/Caddyfile"), plain);
    await model.methods.apply.execute(redirected, ctx);
    assertEquals(stored.at(-1)?.changed, true);
    route.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.apply.execute(route, ctx);
    assertEquals(Object.hasOwn(payloads.at(-1) ?? {}, "rootRedirect"), false);
    assertEquals(await Deno.readTextFile(root + "/Caddyfile"), plain);
    removal.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.remove.execute(removal, ctx);
    assertEquals(await Deno.readTextFile(root + "/Caddyfile"), original);
    // A redirect path that names another route's host is a local path, not
    // a host reference: notes can still be planned, applied and removed.
    const other = {
      ...route,
      name: "other",
      hostname: "other.example.com",
      rootRedirect: "/notes.example.com",
      expectedSha256: String(stored.at(-1)?.afterSha256),
    };
    await model.methods.apply.execute(other, ctx);
    assertStringIncludes(
      await Deno.readTextFile(root + "/Caddyfile"),
      "        redir @root_other /notes.example.com 302\n",
    );
    route.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.plan.execute(route, ctx);
    await model.methods.apply.execute(route, ctx);
    assertEquals(stored.at(-1)?.changed, true);
    removal.expectedSha256 = String(stored.at(-1)?.afterSha256);
    await model.methods.remove.execute(removal, ctx);
    assertEquals(stored.at(-1)?.changed, true);
    assertEquals(
      (await Deno.readTextFile(root + "/Caddyfile")).includes("@swamp_notes"),
      false,
    );
    // The new keys end to end, and an answer without the login is refused.
    const login = {
      ...route,
      basicAuth: { username: "owner", hashFile: "/etc/caddy/auth/notes.hash" },
      streamResponses: true,
      expectedSha256: String(stored.at(-1)?.afterSha256),
    };
    await model.methods.apply.execute(login, ctx);
    assertStringIncludes(
      String(stored.at(-1)?.route),
      "                owner {file./etc/caddy/auth/notes.hash}\n",
    );
    login.expectedSha256 = String(stored.at(-1)?.afterSha256);
    tamper = {
      route: expectedRoute(
        Route.parse({ ...route, expectedSha256: login.expectedSha256 }),
      ),
    };
    await assertRejects(
      () => model.methods.plan.execute(login, ctx),
      Error,
      "contradicts the requested operation",
    );
    // Each refusal of an answer, after a change that worked, says that it may have worked.
    for (
      const bad of [
        { extra: "private-marker" },
        { error: "private-marker" },
        { route: "x".repeat(8193) },
        { requestId: "00000000-0000-4000-8000-000000000009" },
        { serviceActive: false },
      ]
    ) {
      tamper = bad;
      login.streamResponses = !login.streamResponses;
      const before = await Deno.readTextFile(root + "/Caddyfile");
      login.expectedSha256 = await digestOf(before);
      const error = await assertRejects(
        () => model.methods.apply.execute(login, ctx),
        Error,
        "An apply or remove may have worked: inspect before retrying.",
      );
      assertEquals(error.message.includes("private-marker"), false);
      assert(await Deno.readTextFile(root + "/Caddyfile") !== before);
    }
    // The longest route that this proxy takes works end to end.
    tamper = {};
    const long = {
      ...login,
      name: "l".repeat(32),
      hostname: "l".repeat(63) + "." + login.wildcardDomain,
      upstream: "u".repeat(63) + "." + "v".repeat(63) + "." + "w".repeat(63) +
        "." + "x".repeat(61) + ":65535",
      allowedCidrs: longNetworks,
      rootRedirect: "/" + "r".repeat(127),
      basicAuth: {
        username: "u".repeat(32),
        hashFile: "/etc/caddy/auth/" + "f".repeat(64) + ".hash",
      },
      streamResponses: true,
      expectedSha256: await digestOf(
        await Deno.readTextFile(root + "/Caddyfile"),
      ),
    };
    await model.methods.apply.execute(long, ctx);
    const length = String(stored.at(-1)?.route).length;
    assert(length > 4096, String(length));
  } finally {
    await Deno.remove(root, { recursive: true });
  }
});

Deno.test("a refused transport for the new keys names the helper to install", async () => {
  const target = {
    definition: {
      id: "00000000-0000-4000-8000-000000000002",
      name: "YOUR_SSH_MODEL",
    },
    type: { normalized: "@swamp/ssh" },
  };
  const ctx = {
    globalArgs: { sshModel: "YOUR_SSH_MODEL", host: "YOUR_HOST" },
    signal: new AbortController().signal,
    logger: { info: () => {} },
    definitionRepository: {
      findByNameGlobal: (name: string) =>
        Promise.resolve(name === "YOUR_SSH_MODEL" ? target : null),
      findAllByIdGlobal: () => Promise.resolve([target]),
    },
    runModel: () =>
      Promise.resolve({ ok: false as const, error: "PRIVATE_TEST_SENTINEL" }),
    writeResource: () => Promise.resolve({}),
  };
  const route = {
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    upstreamScheme: "http",
    allowedCidrs: ["192.0.2.0/24"],
    expectedSha256: "a".repeat(64),
  };
  const plain = await assertRejects(() =>
    model.methods.plan.execute(route, ctx)
  );
  assertEquals(String(plain).includes("needs"), false);
  const streamed = await assertRejects(() =>
    model.methods.plan.execute({ ...route, streamResponses: true }, ctx)
  );
  assertStringIncludes(String(streamed), await helperDigest());
  assertEquals(String(streamed).includes("hashFile"), false);
  const login = await assertRejects(() =>
    model.methods.plan.execute({
      ...route,
      basicAuth: {
        username: "owner",
        hashFile: "/etc/caddy/auth/notes.hash",
      },
    }, ctx)
  );
  assertStringIncludes(String(login), await helperDigest());
  assertStringIncludes(String(login), "group caddy, mode 0640");
  for (const error of [plain, streamed, login]) {
    assertEquals(String(error).includes("PRIVATE_TEST_SENTINEL"), false);
  }
});

Deno.test("the helper entry admits optional route keys only for plan and apply", async () => {
  // Root is simulated and the transaction is replaced, so this checks only
  // the entry's key admission, never a real Caddyfile or sudo.
  const harness = String.raw`
import io
os.geteuid=lambda:0
_load_env=lambda path:None
seen=[]
def transaction(p):
    seen.append(p)
    if p['name']=='login_error': raise LoginError('fixed login text')
    if p['name']=='other_error': raise RuntimeError('PRIVATE_TEST_SENTINEL')
    return {'ok':True}
cases=json.loads(sys.argv[1]);codes=[];errors=[]
for case in cases:
    sys.stdin=io.TextIOWrapper(io.BytesIO(json.dumps(case).encode()))
    out=io.StringIO();real=sys.stdout;sys.stdout=out
    try: code=main()
    finally: sys.stdout=real
    codes.append(code);errors.append(json.loads(out.getvalue()).get('error'))
print(json.dumps({'codes':codes,'seen':[[s.get('rootRedirect'),s.get('basicAuth'),s.get('streamResponses')] for s in seen],'errors':errors[-2:]}))
`;
  const requestId = "00000000-0000-4000-8000-000000000001";
  const route = {
    requestId,
    name: "notes",
    hostname: "notes.example.com",
    wildcardDomain: "example.com",
    upstream: "192.0.2.20:8000",
    upstreamScheme: "http",
    allowedCidrs: ["192.0.2.0/24"],
    expectedSha256: "a".repeat(64),
  };
  const basicAuth = {
    username: "owner",
    hashFile: "/etc/caddy/auth/notes.hash",
  };
  const cases = [
    { ...route, action: "plan", rootRedirect: "/dashboard" },
    { ...route, action: "apply", rootRedirect: "/dashboard" },
    { ...route, action: "apply" },
    { action: "inspect", requestId, rootRedirect: "/dashboard" },
    {
      action: "remove",
      requestId,
      name: "notes",
      hostname: "notes.example.com",
      wildcardDomain: "example.com",
      expectedSha256: "a".repeat(64),
      rootRedirect: "/dashboard",
    },
    { ...route, action: "plan", rootRedirectX: "/dashboard" },
    { ...route, action: "plan", basicAuth, streamResponses: true },
    { action: "inspect", requestId, basicAuth },
    { action: "inspect", requestId, streamResponses: true },
    { ...route, action: "plan", name: "login_error" },
    { ...route, action: "plan", name: "other_error" },
  ];
  const source = helperSource.replace(
    "if __name__=='__main__':\n    sys.exit(main())",
    "",
  );
  assertEquals(source === helperSource, false);
  const out = await new Deno.Command("python3", {
    args: ["-c", source + harness, JSON.stringify(cases)],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!out.success) throw new Error(new TextDecoder().decode(out.stderr));
  assertEquals(JSON.parse(new TextDecoder().decode(out.stdout)), {
    codes: [0, 0, 0, 1, 1, 2, 0, 1, 1, 1, 1],
    seen: [
      ["/dashboard", null, null],
      ["/dashboard", null, null],
      [null, null, null],
      [null, basicAuth, true],
      [null, null, null],
      [null, null, null],
    ],
    errors: [
      "fixed login text",
      "Caddy operation refused or failed; inspect protected host state before retrying",
    ],
  });
});

Deno.test("the longest valid route fits in the answer that is accepted", () => {
  const domain = ["a".repeat(63), "b".repeat(63), "c".repeat(60)].join(".");
  const longest = expectedRoute(Route.parse({
    name: "a".repeat(32),
    hostname: "h".repeat(63) + "." + domain,
    wildcardDomain: domain,
    expectedSha256: "a".repeat(64),
    upstream: "u".repeat(253) + ":65535",
    upstreamScheme: "https",
    upstreamCaFile: "/etc/caddy/trust/" + "k".repeat(234) + ".pem",
    allowedCidrs: longNetworks,
    rootRedirect: "/" + "r".repeat(127),
    basicAuth: {
      username: "u".repeat(32),
      hashFile: "/etc/caddy/auth/" + "f".repeat(64) + ".hash",
    },
    streamResponses: true,
  }));
  assert(longest.length > 4096 && longest.length < 5000);
  // The schema of the stored operation is the schema of the answer, with the transport.
  const operation = {
    requestId: "00000000-0000-4000-8000-000000000001",
    action: "apply",
    beforeSha256: "a".repeat(64),
    afterSha256: "b".repeat(64),
    changed: true,
    validated: true,
    serviceActive: true,
    backupPath: null,
    route: longest,
    transport: {
      modelId: "00000000-0000-4000-8000-000000000002",
      host: "YOUR_HOST",
      name: "run-script-YOUR_HOST",
      version: 1,
    },
  };
  assertEquals(
    model.resources.operation.schema.parse(operation).route,
    longest,
  );
});
