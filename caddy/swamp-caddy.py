#!/usr/bin/python3
# Generated from driver.ts + helper.ts; do not edit by hand. Install root-owned at /usr/local/sbin/swamp-caddy.
import os,pathlib,selectors,signal,stat,subprocess,time

def protected_path(value,kind='file',owner=0):
    path=pathlib.Path(value)
    if not path.is_absolute() or str(path)!=value or '..' in path.parts:
        raise RuntimeError('Expected a canonical absolute protected path')
    for component in [*reversed(path.parents),path]:
        meta=component.lstat()
        if stat.S_ISLNK(meta.st_mode): raise RuntimeError('Protected path must not contain symlinks')
        if meta.st_uid not in (0,owner) or meta.st_mode & 0o022:
            raise RuntimeError('Protected path must be owned by its privileged operator and not writable by others')
        final=component==path
        expected=stat.S_ISDIR(meta.st_mode) if not final or kind=='directory' else stat.S_ISREG(meta.st_mode)
        if not expected: raise RuntimeError('Protected path has an unsupported file type')
        if final and kind=='executable' and not meta.st_mode & 0o111:
            raise RuntimeError('Protected executable lacks execute permission')
    return meta

def bounded_process(argv,input=None,timeout=45,limit=16384):
    # Stderr is never retained: Caddy diagnostics can contain credentials.
    deadline=time.monotonic()+timeout
    p=subprocess.Popen(argv,stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
    output=bytearray(); pending=memoryview(input or b''); selector=selectors.DefaultSelector()
    try:
        os.set_blocking(p.stdout.fileno(),False); selector.register(p.stdout,selectors.EVENT_READ)
        if p.stdin is not None:
            os.set_blocking(p.stdin.fileno(),False)
            if pending: selector.register(p.stdin,selectors.EVENT_WRITE)
            else: p.stdin.close()
        while selector.get_map():
            remaining=deadline-time.monotonic()
            if remaining<=0: raise RuntimeError('Command deadline exceeded; diagnostics withheld')
            for key,_ in selector.select(min(remaining,0.1)):
                if key.fileobj is p.stdin:
                    try: count=os.write(p.stdin.fileno(),pending[:4096])
                    except BrokenPipeError: count=len(pending)
                    pending=pending[count:]
                    if not pending: selector.unregister(p.stdin);p.stdin.close()
                else:
                    chunk=os.read(p.stdout.fileno(),4096)
                    if not chunk: selector.unregister(p.stdout);p.stdout.close()
                    else:
                        if len(output)+len(chunk)>limit: raise RuntimeError('Command output limit exceeded; diagnostics withheld')
                        output.extend(chunk)
        try: code=p.wait(timeout=max(0,deadline-time.monotonic()))
        except subprocess.TimeoutExpired: raise RuntimeError('Command deadline exceeded; diagnostics withheld') from None
        return subprocess.CompletedProcess(argv,code,bytes(output),b'')
    finally:
        selector.close()
        # The privileged helper can kill its command group. An unprivileged
        # wrapper cannot promise cancellation of an already elevated helper.
        try: os.killpg(p.pid,signal.SIGKILL)
        except (ProcessLookupError,PermissionError): pass
        for pipe in (p.stdin,p.stdout):
            if pipe is not None: pipe.close()
        try: p.wait(timeout=1)
        except subprocess.TimeoutExpired: pass

import os,sys,json,re,hashlib,pathlib,tempfile,subprocess,fcntl,shutil,uuid,ipaddress,grp

def digest(value): return hashlib.sha256(value).hexdigest()
def file_identity(meta):
    return (meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,
            meta.st_nlink,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns)

def require_unchanged(path,meta,expected):
    # All administrative writers must honor the same flock. These checks
    # detect observed drift; they are not CAS against a writer ignoring it.
    if path.is_symlink() or file_identity(path.lstat())!=file_identity(meta) or digest(path.read_bytes())!=expected:
        raise RuntimeError('Concurrent configuration content or metadata edit; refusing replacement')

def client_networks(values):
    if not isinstance(values,list) or not 1<=len(values)<=32: raise RuntimeError('One to 32 client networks required')
    if not all(isinstance(c,str) for c in values): raise RuntimeError('Client networks must be CIDR strings')
    # ipaddress keeps an IPv6 scope such as %{env.X} as it is; Caddy would expand it.
    if not all(re.fullmatch(r'[0-9a-fA-F:.]+/[0-9]{1,3}',c) for c in values): raise RuntimeError('Client networks must be plain CIDRs without a scope')
    networks=[ipaddress.ip_network(c,strict=True) for c in values]
    for version in (4,6):
        if any(n.prefixlen==0 for n in ipaddress.collapse_addresses(n for n in networks if n.version==version)):
            raise RuntimeError('Explicit non-universal client networks required')
    return [str(n) for n in networks]

def run(argv):
    p=bounded_process(argv)
    if p.returncode: raise RuntimeError('Command failed: '+pathlib.Path(argv[0]).name+' '+argv[1]+'; output withheld because Caddy diagnostics may contain secrets')
    return p.stdout.decode().strip()

def service_active(binary):
    p=bounded_process([binary,'is-active','caddy'],limit=256)
    state=p.stdout.decode().strip()
    if p.returncode==0 and state=='active': return True
    if p.returncode==3 and state in ('inactive','failed','activating','deactivating','reloading'): return False
    raise RuntimeError('Unable to determine Caddy service state; diagnostics withheld')

# New routes and blocks read back from the Caddyfile pass the same patterns.
DNS_NAME=r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+'
CA_FILE=r'/etc/caddy/trust/[a-zA-Z0-9_-]+\.pem'

def upstream_address(value):
    if not re.fullmatch(r'(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}',value) or not 0<int(value.rsplit(':',1)[1])<65536:
        raise RuntimeError('Upstream must be host:port without credentials or directives')
    return value

# One or more /segments; no empty, '.' or '..' segment (no loop, no traversal).
ROOT_REDIRECT=r'(?:/(?!\.\.?(?:/|$))[a-zA-Z0-9._~-]+)+'

def root_redirect(value):
    # Optional means absent: an explicit null is refused like any other non-string.
    if not isinstance(value,str) or len(value)>128 or not re.fullmatch(ROOT_REDIRECT,value):
        raise RuntimeError('Root redirect must be one local absolute path without dot segments, query, placeholder or scheme')
    return value

# Password hashes live only in files here; a route names one file, never a hash.
LOGIN_DIR='/etc/caddy/auth'

class LoginError(RuntimeError):
    """Fixed text only: never file content, so the entry point may report it."""

def basic_auth(value):
    # Optional means absent: an explicit null is refused, never read as "no login".
    if not isinstance(value,dict) or set(value)!={'username','hashFile'} or not all(isinstance(v,str) for v in value.values()):
        raise LoginError('Basic login needs exactly a username and a hashFile')
    if not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,31}',value['username']): raise LoginError('Basic login username is not supported')
    if not re.fullmatch(re.escape(LOGIN_DIR)+r'/[a-zA-Z0-9_-]{1,64}\.hash',value['hashFile']):
        raise LoginError('Login hash file must be one .hash file directly under '+LOGIN_DIR)
    return (value['username'],value['hashFile'])

def caddy_group():
    try: return grp.getgrnam('caddy').gr_gid
    except KeyError: raise LoginError('Login hash file needs the caddy group on this host') from None

def validate_hash_file(value):
    # Caddy itself accepts plaintext that happens to be base64 and any string
    # that starts with a dollar sign, so the exact bcrypt shape is checked here.
    try:
        protected_path(value,owner=os.geteuid())
        fd=os.open(value,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as source:
            meta=os.fstat(source.fileno());data=source.read(129)
    except (OSError,RuntimeError):
        raise LoginError('Login hash file must exist as a regular file without symlinks, writable only by root in every parent') from None
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_gid!=caddy_group()
            or stat.S_IMODE(meta.st_mode) not in (0o640,0o440)):
        raise LoginError('Login hash file must be owned by root, group caddy, mode 0640')
    if not re.fullmatch(rb'\$2[aby]\$1[0-6]\$[./A-Za-z0-9]{53}\n?',data):
        raise LoginError('Login hash file must hold exactly one bcrypt hash of cost 10 to 16; content withheld')

def render_redirect(name,networks,target):
    # Caddy sorts redir before respond inside a handle, so the allowlist is
    # repeated here: an excluded client never receives the redirect and still
    # reaches the 403. Only browser navigations to exactly / redirect; API,
    # health and WebSocket upgrade requests on / still reach the upstream.
    return ['        @root_'+name+' {','            path /','            method GET',
        '            header Accept *text/html*','            not header Upgrade *',
        '            remote_ip '+' '.join(networks),'        }',
        '        redir @root_'+name+' '+target+' 302']

def render_block(name,host,upstream,networks,scheme='http',ca=None,redirect=None,login=None,stream=False):
    options=[]
    if scheme=='https': options+=['            transport http {','                tls_trust_pool file '+ca,'            }']
    if login is not None: options+=['            header_up -Authorization']
    if stream: options+=['            flush_interval -1']
    proxy=['        reverse_proxy '+('https://' if scheme=='https' else '')+upstream+(' {' if options else '')]+options+(['        }'] if options else [])
    deny=['        respond @outside_'+name+' "Forbidden" 403']
    rest=(render_redirect(name,networks,redirect) if redirect is not None else [])+proxy
    if login is not None:
        # Caddy would sort redir and basic_auth before respond. A route keeps
        # this written order: 403 off the allowlist, then login, then the rest.
        # The file placeholder is resolved by Caddy when it loads the config.
        auth=['        basic_auth {','            '+login[0]+' {file.'+login[1]+'}','        }']
        rest=['        route {']+['    '+line for line in deny+auth+rest]+['        }'];deny=[]
    return '\n'.join(['    # BEGIN swamp-caddy '+name,'    @swamp_'+name+' host '+host,'    handle @swamp_'+name+' {',
        '        @outside_'+name+' not remote_ip '+' '.join(networks),
        ]+deny+rest+['    }','    # END swamp-caddy '+name])+'\n'

def managed_blocks(text):
    # Only complete, canonical blocks immediately following a plain wildcard
    # header are owned. Markers never authorize deletion of arbitrary spans.
    lines=text.splitlines(keepends=True); result={}; opened=None; offset=0
    for line in lines:
        if re.search(r'#\s*(?:BEGIN|END)\s+swamp-caddy',line):
            marker=re.fullmatch(r'    # (BEGIN|END) swamp-caddy ([a-z][a-z0-9_]{0,31})\n',line)
            if not marker: raise RuntimeError('Malformed managed markers')
            side,name=marker.groups()
            if side=='BEGIN':
                if opened is not None or name in result: raise RuntimeError('Malformed managed markers')
                opened=(name,offset)
            else:
                if opened is None or opened[0]!=name: raise RuntimeError('Malformed managed markers')
                start=opened[1];stop=offset+len(line);body=text[start:stop];parts=body.splitlines()
                match=re.fullmatch(r'    @swamp_'+re.escape(name)+r' host ('+DNS_NAME+')',parts[1]) if len(parts)>=8 else None
                if not match: raise RuntimeError('Malformed managed markers or block')
                host=match[1]
                networks=parts[3].removeprefix('        @outside_'+name+' not remote_ip ').split(' ')
                try:
                    networks=client_networks(networks)
                except (ValueError,RuntimeError): raise RuntimeError('Malformed managed markers or networks')
                # Read each optional value by its line shape; only the exact
                # re-render below decides whether the block is canonical.
                found=lambda pattern: re.search(r'^ +'+pattern+r'$',body,re.M)
                target=found(r'redir @root_'+re.escape(name)+r' (\S+) 302')
                user=found(r'(\S+) \{file\.(\S+)\}')
                try:
                    redirect=root_redirect(target[1]) if target else None
                    login=basic_auth({'username':user[1],'hashFile':user[2]}) if user else None
                except RuntimeError: raise RuntimeError('Malformed managed markers or route options') from None
                proxy=found(r'reverse_proxy (https://)?(\S+)(?: \{)?')
                try: upstream=upstream_address(proxy[2] if proxy else '')
                except RuntimeError: raise RuntimeError('Malformed managed markers or proxy') from None
                scheme='https' if proxy[1] else 'http'
                ca=found(r'tls_trust_pool file ('+CA_FILE+')')
                if scheme=='https' and not ca: raise RuntimeError('Malformed managed markers or proxy')
                stream=found(r'flush_interval -1') is not None
                if body!=render_block(name,host,upstream,networks,scheme,ca[1] if ca else None,redirect,login,stream): raise RuntimeError('Malformed managed markers or block')
                anchors=list(re.finditer(r'^\*\.([a-z0-9.-]+)\s*\{[ \t]*\n',text[:start],re.M))
                if not anchors: raise RuntimeError('Managed markers outside wildcard header')
                anchor=anchors[-1];prefix=text[anchor.end():start]
                for other_start,other_stop,_,_ in result.values():
                    if other_start>=anchor.end(): prefix=prefix.replace(text[other_start:other_stop],'',1)
                zone=anchor[1]
                if prefix.strip() or not host.endswith('.'+zone) or host.count('.')!=zone.count('.')+1: raise RuntimeError('Managed markers outside owning wildcard header')
                result[name]=(start,stop,host,zone);opened=None
        offset+=len(line)
    if opened is not None: raise RuntimeError('Malformed managed markers')
    return result

def check_logins(text):
    # One reload loads every login in the file, so each one that stays is
    # checked, not only the submitted route. A removed route is not in text.
    for start,stop,host,_ in managed_blocks(text).values():
        login=re.search(r' \{file\.(\S+)\}$',text[start:stop],re.M)
        if login:
            try: validate_hash_file(login[1])
            except LoginError as error: raise LoginError('Site '+host+': '+str(error)) from None

def host_scan_text(text):
    # A redirect target in a verified managed block is a local path, never a
    # host reference, so it is masked before the collision scan. Every other
    # byte, including all text outside verified blocks, is still scanned.
    for start,stop,_,_ in sorted(managed_blocks(text).values(),reverse=True):
        body=re.sub(r'^( +redir @root_[a-z][a-z0-9_]{0,31} )\S+( 302)$',lambda m:m[1]+'/'+m[2],text[start:stop],flags=re.M)
        text=text[:start]+body+text[stop:]
    return text

def validate_ca_file(value):
    if not isinstance(value,str) or not re.fullmatch(CA_FILE,value):
        raise RuntimeError('CA file must be a PEM under /etc/caddy/trust')
    ca=pathlib.Path(value)
    for component in [ca.parent,ca]:
        if component.is_symlink(): raise RuntimeError('CA path must not contain symlinks')
        meta=component.stat()
        if meta.st_uid!=0 or meta.st_mode & 0o022:
            raise RuntimeError('CA directory and file must be root-owned and not writable by others')
    if not ca.is_file(): raise RuntimeError('CA must be a regular file')
    if ca.stat().st_size>65536: raise RuntimeError('CA file exceeds 64 KiB')
    pem=ca.read_text()
    if 'PRIVATE KEY' in pem or not pem.startswith('-----BEGIN CERTIFICATE-----'):
        raise RuntimeError('CA file must contain public certificates only')
    return value

def transaction(p):
    path=pathlib.Path(p['configPath'])
    if not path.is_absolute() or path.name!='Caddyfile' or path.is_symlink() or not path.is_file():
        raise RuntimeError('Expected a regular absolute Caddyfile path')
    if p['action'] not in ('inspect','plan','apply','remove'): raise RuntimeError('Invalid action')
    # main() requires root; current-UID ownership also permits disposable
    # unprivileged transaction fixtures without a production bypass flag.
    protected_path(str(path),owner=os.geteuid())
    protected_path(p['systemctlBinary'],'executable',os.geteuid())
    if p['action']!='inspect': protected_path(p['caddyBinary'],'executable',os.geteuid())
    lockpath=path.parent/'.swamp-caddy.lock'
    fd=os.open(str(lockpath),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as lock:
        protected_path(str(lockpath),owner=os.geteuid())
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with open(path,'rb') as source:
            meta=os.fstat(source.fileno());original=source.read(1048577)
        before=digest(original)
        if len(original)>1048576: raise RuntimeError('Caddyfile exceeds 1 MiB limit')
        active=service_active(p['systemctlBinary'])
        result={'requestId':p['requestId'],'action':p['action'],'beforeSha256':before,
                'afterSha256':before,'changed':False,'validated':False,'serviceActive':active,
                'backupPath':None,'route':None}
        if p['action']=='inspect': return result
        if not active: raise RuntimeError('Caddy must already be active')
        if p.get('expectedSha256')!=before: raise RuntimeError('Caddyfile changed since inspection; inspect and plan again')
        name=p['name']; host=p['hostname']; zone=p['wildcardDomain']
        if not re.fullmatch(r'[a-z][a-z0-9_]{0,31}',name): raise RuntimeError('Invalid route name')
        if not re.fullmatch(DNS_NAME,host) or not re.fullmatch(DNS_NAME,zone) or host.count('.')!=zone.count('.')+1 or not host.endswith('.'+zone): raise RuntimeError('Host must be one label beneath wildcard domain')
        begin='    # BEGIN swamp-caddy '+name
        end='    # END swamp-caddy '+name
        text=original.decode('utf-8')
        if '\r' in text: raise RuntimeError('Normalize CRLF manually before managing routes')
        if re.search(r'^\s*import\s',text,re.M): raise RuntimeError('Imported configuration needs an import-aware transaction; refusing to validate a partial configuration')
        blocks=managed_blocks(text)
        if name in blocks:
            start,stop,owned_host,owned_zone=blocks[name]
            if owned_host!=host or owned_zone!=zone:
                raise RuntimeError('Managed route identity differs; inspect before removal or replacement')
            text=text[:start]+text[stop:]
        if p['action']=='remove':
            candidate=text.encode()
            result.update(afterSha256=digest(candidate),changed=candidate!=original,route=None)
        else:
            upstream=upstream_address(p['upstream'])
            scheme=p.get('upstreamScheme','https'); ca=p.get('upstreamCaFile')
            if scheme not in ('http','https'): raise RuntimeError('Invalid upstream scheme')
            if scheme=='https': validate_ca_file(ca)
            elif ca is not None: raise RuntimeError('HTTP upstream must not specify a CA file')
            networks=client_networks(p.get('allowedCidrs'))
            redirect=root_redirect(p['rootRedirect']) if 'rootRedirect' in p else None
            login=basic_auth(p['basicAuth']) if 'basicAuth' in p else None
            stream=p.get('streamResponses',False)
            if not isinstance(stream,bool): raise RuntimeError('streamResponses must be true or false')
            if re.search(r'(?<![a-zA-Z0-9_.-])'+re.escape(host)+r'\.?(?![a-zA-Z0-9_.-])',host_scan_text(text),re.I): raise RuntimeError('Host already occurs outside this managed route')
            anchor=re.compile(r'^\*\.'+re.escape(zone)+r'\s*\{[ \t]*$',re.M)
            matches=list(anchor.finditer(text))
            if len(matches)!=1: raise RuntimeError('Expected exactly one plain wildcard site header; inspect layout before adapting')
            block=render_block(name,host,upstream,networks,scheme,ca,redirect,login,stream)
            insert=matches[0].end()+1
            if text[matches[0].end():insert]!='\n': raise RuntimeError('Wildcard header needs a newline')
            candidate=(text[:insert]+block+text[insert:]).encode()
            # A larger file would lock every later operation out, inspect included.
            if len(candidate)>1048576: raise RuntimeError('Caddyfile would exceed the 1 MiB limit')
            result.update(afterSha256=digest(candidate),changed=candidate!=original,route=block)
        check_logins(candidate.decode())
        with tempfile.TemporaryDirectory(prefix='.swamp-caddy-',dir=path.parent) as temp:
            staged=pathlib.Path(temp)/'Caddyfile'; staged.write_bytes(candidate); staged.chmod(0o600)
            # Validation requires real module provisioning, not only adaptation.
            run([p['caddyBinary'],'validate','--config',str(staged),'--adapter','caddyfile'])
            result['validated']=True
            require_unchanged(path,meta,before)
            if p['action']=='plan': return result
            if not result['changed']:
                # Reconcile a previous interrupted disk replacement, even when
                # desired bytes already match. This never restarts the service.
                run([p['systemctlBinary'],'reload','caddy'])
                if not service_active(p['systemctlBinary']): raise RuntimeError('Caddy inactive after reload')
                require_unchanged(path,meta,before)
                return result
            backups=path.parent/'.swamp-caddy-backups'
            if backups.is_symlink(): raise RuntimeError('Backup directory must not be a symlink')
            backups.mkdir(mode=0o700,exist_ok=True)
            protected_path(str(backups),'directory',os.geteuid())
            if backups.stat().st_mode & 0o077: raise RuntimeError('Backup directory must be private')
            # Reserve one slot before writing, so repeated failed reloads also
            # retain at most five backups. Never prune foreign files/symlinks.
            owned=[]
            for entry in backups.iterdir():
                if re.fullmatch(r'[a-f0-9]{64}-[a-f0-9]{32}\.Caddyfile',entry.name):
                    info=entry.lstat()
                    if stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode & 0o077:
                        owned.append(entry)
            owned.sort(key=lambda entry:(entry.stat().st_mtime_ns,entry.name),reverse=True)
            for entry in owned[4:]: entry.unlink()
            backup=backups/(before+'-'+uuid.uuid4().hex+'.Caddyfile')
            with open(backup,'xb') as f:
                os.chmod(backup,0o600); f.write(original); f.flush(); os.fsync(f.fileno())
            if digest(backup.read_bytes())!=before: raise RuntimeError('Backup verification failed')
            result['backupPath']=str(backup)
            os.chown(staged,meta.st_uid,meta.st_gid); os.chmod(staged,meta.st_mode & 0o777)
            with open(staged,'rb') as f: os.fsync(f.fileno())
            require_unchanged(path,meta,before)
            os.replace(staged,path)
            applied_meta=path.lstat()
            try:
                run([p['systemctlBinary'],'reload','caddy'])
                if not service_active(p['systemctlBinary']): raise RuntimeError('Caddy inactive after reload')
                require_unchanged(path,applied_meta,result['afterSha256'])
            except Exception as error:
                require_unchanged(path,applied_meta,result['afterSha256'])
                # A reload that timed out can still run later and read the live
                # path. The original may name a login file not checked above,
                # so check first; if it is bad, the checked candidate stays.
                try: check_logins(original.decode())
                except LoginError as bad:
                    raise LoginError(str(bad)+'. The operation failed and was not rolled back: the requested configuration stays in the Caddyfile, and the earlier one is in '
                        +str(backup)+'. What Caddy runs now is unknown. Repair the hash file, or delete it if no site uses it. Start Caddy if it is not active. '
                        'Then run inspect, and run the operation again to load the Caddyfile') from error
                staged.write_bytes(original); os.chown(staged,meta.st_uid,meta.st_gid); staged.chmod(meta.st_mode & 0o777)
                require_unchanged(path,applied_meta,result['afterSha256'])
                os.replace(staged,path)
                restored_meta=path.lstat()
                try:
                    run([p['systemctlBinary'],'reload','caddy'])
                    if not service_active(p['systemctlBinary']): raise RuntimeError('Inactive')
                    require_unchanged(path,restored_meta,before)
                except Exception as rollback_error: raise RuntimeError('Rollback/reload could not be verified; preserved backup: '+str(backup)) from rollback_error
                raise RuntimeError('Apply failed; original Caddyfile restored and reloaded') from error
        return result


# ---- swamp-caddy: root-owned helper entry ----
ENVFILE='/etc/caddy/caddy.env'
FIXED={'configPath':'/etc/caddy/Caddyfile','caddyBinary':'/usr/bin/caddy','systemctlBinary':'/usr/bin/systemctl'}
ALLOWED={'action','requestId','name','hostname','wildcardDomain','upstream','upstreamScheme','upstreamCaFile','allowedCidrs','rootRedirect','basicAuth','streamResponses','expectedSha256'}|set(FIXED)

def _load_env(path):
    try:
        protected_path(path)
        if pathlib.Path(path).stat().st_size>65536: raise RuntimeError('Environment file exceeds limit')
        with open(path) as f:
            for line in f:
                line=line.strip()
                if not line or line.startswith('#') or '=' not in line: continue
                k,v=line.split('=',1); os.environ.setdefault(k.strip(),v.strip().strip('"').strip("'"))
    except FileNotFoundError:
        pass

def _unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate field')
        result[key]=value
    return result

def main():
    if os.geteuid()!=0:
        print(json.dumps({'error':'swamp-caddy must run as root through sudo'})); return 3
    try:
        raw=sys.stdin.buffer.read(16385)
        if len(raw)>16384: raise ValueError('Oversized payload')
        p=json.loads(raw,object_pairs_hook=_unique_object,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Unsupported constant')))
    except Exception:
        print(json.dumps({'error':'payload is not JSON'})); return 2
    if not isinstance(p,dict) or not set(p)<=ALLOWED:
        print(json.dumps({'error':'payload carries unexpected keys'})); return 2
    for k,v in FIXED.items():
        if p.get(k,v)!=v:
            print(json.dumps({'error':'refusing caller-supplied '+k})); return 2
        p[k]=v
    if not isinstance(p.get('requestId'),str) or not re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}',p['requestId']):
        print(json.dumps({'error':'invalid requestId'})); return 2
    try:
        if p.get('action')=='inspect':
            if set(p)-set(FIXED)!={'action','requestId'}: raise RuntimeError('Inspection carries unsupported fields')
        elif p.get('action')=='remove':
            if set(p)-set(FIXED)!={'action','requestId','name','hostname','wildcardDomain','expectedSha256'}: raise RuntimeError('Removal carries unsupported fields')
        elif p.get('action') in ('plan','apply'):
            required={'action','requestId','name','hostname','wildcardDomain','upstream','allowedCidrs','expectedSha256'}
            if not required<=set(p): raise RuntimeError('Route fields are incomplete')
        else: raise RuntimeError('Unsupported action')
        _load_env(ENVFILE)
        if p.get('upstreamCaFile') is not None: protected_path(p['upstreamCaFile'])
        result=transaction(p)
    except LoginError as error:
        print(json.dumps({'error':str(error)})); return 1
    except Exception:
        print(json.dumps({'error':'Caddy operation refused or failed; inspect protected host state before retrying'})); return 1
    print(json.dumps(result)); return 0

if __name__=='__main__':
    sys.exit(main())
