#!/usr/bin/env python3
"""Real Caddy/root-helper integration, ONLY on an empty disposable hosted runner.

Creates and removes fixed-path test resources; never run on a real proxy.
No provider credentials, production service, or Swamp platform is used.
"""
import base64
import grp
from contextlib import closing
import hashlib
import http.client
import http.server
import json
import os
import pwd
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=60)


def main():
    if (sys.argv[1:2] != ["--disposable-hosted-runner"] or os.geteuid() != 0
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("Requires explicit disposable GitHub-hosted runner opt-in and root")
    binary = Path(sys.argv[2]).resolve(strict=True)
    helper = Path(__file__).resolve().parents[1] / "caddy/swamp-caddy.py"
    root = Path("/run/caddy-publication-test")
    config = Path("/etc/caddy")
    installed = Path("/usr/bin/caddy")
    installed_helper = Path("/usr/local/sbin/swamp-caddy")
    unit = Path("/etc/systemd/system/caddy.service")
    # Refuse even inactive/preinstalled resources. This script never adopts them.
    for path in (root, config, installed, installed_helper, unit):
        if path.exists() or path.is_symlink():
            raise RuntimeError("Refusing preexisting Caddy test resource")
    # A filtered zero-row list exits 1, indistinguishable from operational
    # errors. Require successful unfiltered enumeration instead; never waive 1.
    known = subprocess.run(["systemctl", "list-unit-files", "--no-legend", "--no-pager", "--full"],
                           check=True, stdout=subprocess.PIPE, timeout=20)
    if any(row.split()[0] == b"caddy.service" for row in known.stdout.splitlines() if row.split()):
        raise RuntimeError("Refusing preexisting Caddy unit")
    # Also reject loaded/transient units that have no installed unit file.
    state = subprocess.run(["systemctl", "show", "caddy.service", "--no-pager",
                            "--property=LoadState", "--property=ActiveState"],
                           check=True, stdout=subprocess.PIPE, timeout=20)
    if set(state.stdout.splitlines()) != {b"LoadState=not-found", b"ActiveState=inactive"}:
        raise RuntimeError("Refusing preexisting or indeterminate Caddy unit state")
    if (any(entry.gr_name == "caddy" for entry in grp.getgrall())
            or any(entry.pw_name == "caddy" for entry in pwd.getpwall())):
        raise RuntimeError("Refusing preexisting caddy user or group")
    for port in (12019, 18443, 18444):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))

    backend = None
    group_added = user_added = False
    root.mkdir(mode=0o700)
    try:
        # The service runs as its own account, as the official package does, so
        # a hash file that only root can read fails here as it would for real.
        # Each flag is set only after success: cleanup deletes only its own.
        command("groupadd", "--system", "caddy")
        group_added = True
        command("useradd", "--system", "--gid", "caddy", "--no-create-home",
                "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "caddy")
        user_added = True
        uid, gid = pwd.getpwnam("caddy").pw_uid, grp.getgrnam("caddy").gr_gid
        os.chown(root, 0, gid)
        root.chmod(0o750)
        state_dir = root / "state"
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, uid, gid)
        config.mkdir(mode=0o755)
        (config / "trust").mkdir(mode=0o755)
        shutil.copyfile(binary, installed)
        installed.chmod(0o755)
        shutil.copyfile(helper, installed_helper)
        installed_helper.chmod(0o755)
        # Generate only throwaway public/private fixture material, never print it.
        for name in ("backend", "unrelated"):
            command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(root / (name + ".key")),
                    "-out", str(root / (name + ".pem")), "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:TRUE")
            shutil.copyfile(root / (name + ".pem"), config / "trust" / (name + ".pem"))
            (config / "trust" / (name + ".pem")).chmod(0o644)

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, body, send_body=True):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if send_body:
                    self.wfile.write(body)

            def do_GET(self):
                if self.headers.get("Authorization") is not None:
                    return self.reply(b"fixture-authorization-seen")
                # Distinct bodies prove which requests reached the upstream unchanged.
                self.reply(b"fixture-upgrade-seen" if self.headers.get("Upgrade") == "websocket"
                           else b"fixture-backend-ok")

            def do_HEAD(self):
                self.reply(b"fixture-backend-ok", send_body=False)

            def do_POST(self):
                self.reply(b"fixture-backend-post")

            def log_message(self, *_):
                pass

        backend = http.server.ThreadingHTTPServer(("127.0.0.1", 18444), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "backend.pem", root / "backend.key")
        backend.socket = tls.wrap_socket(backend.socket, server_side=True)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        caddyfile = config / "Caddyfile"
        original = ("{\n    admin 127.0.0.1:12019\n    https_port 18443\n"
                    "    auto_https disable_redirects\n    skip_install_trust\n"
                    "    storage file_system {\n        root /run/caddy-publication-test/state/storage\n    }\n}\n"
                    "*.example.com {\n    bind 127.0.0.1\n    tls internal\n"
                    "    respond \"fixture-baseline\" 404\n}\n").encode()
        caddyfile.write_bytes(original)
        os.chown(caddyfile, 0, gid)
        caddyfile.chmod(0o640)
        # A one-shot injected ExecReload failure exercises real systemd failure
        # and the helper's second, successful reload of the restored original.
        reloader = root / "reload.py"
        reloader.write_text("import os,pathlib,sys\n"
                            "p=pathlib.Path('/run/caddy-publication-test/state/fail-next-reload')\n"
                            "if p.exists(): p.unlink();sys.exit(1)\n"
                            "os.execv('/usr/bin/caddy',['caddy','reload','--config',"
                            "'/etc/caddy/Caddyfile','--adapter','caddyfile',"
                            "'--address','127.0.0.1:12019','--force'])\n")
        reloader.chmod(0o644)
        unit.write_text("[Unit]\nDescription=Disposable publication integration fixture\n"
                        "[Service]\nType=simple\nUser=caddy\nGroup=caddy\n"
                        "Environment=HOME=/run/caddy-publication-test/state\n"
                        "Environment=XDG_CONFIG_HOME=/run/caddy-publication-test/state/config\n"
                        "ExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile\n"
                        "ExecReload=/usr/bin/python3 /run/caddy-publication-test/reload.py\n"
                        "TimeoutStopSec=10\n")
        command("systemctl", "daemon-reload")
        command("systemctl", "start", "caddy")
        ca = state_dir / "storage/pki/authorities/local/root.crt"
        for _ in range(100):
            if ca.exists():
                break
            time.sleep(0.1)
        front_tls = ssl.create_default_context(cafile=str(ca))

        class LocalTLS(http.client.HTTPSConnection):
            def connect(self):
                raw = socket.create_connection(("127.0.0.1", 18443), timeout=5)
                self.sock = front_tls.wrap_socket(raw, server_hostname="notes.example.com")

        def probe(status, body=None):
            for attempt in range(30):
                try:
                    with closing(LocalTLS("notes.example.com", timeout=5)) as connection:
                        connection.request("GET", "/")
                        response = connection.getresponse()
                        received = response.read(4096)
                        if response.status == status and (body is None or received == body):
                            return
                except (OSError, http.client.HTTPException):
                    pass
                if attempt < 29:
                    time.sleep(0.1)
            raise AssertionError("Real TLS endpoint did not return the expected status/body")

        def expect(method, path, headers, status, location=None, body=None):
            # Same bounded retry as probe(), for any method, path and headers.
            for attempt in range(30):
                try:
                    with closing(LocalTLS("notes.example.com", timeout=5)) as connection:
                        connection.request(method, path, headers=headers)
                        response = connection.getresponse()
                        received = response.read(4096)
                        if (response.status == status
                                and (location is None or response.getheader("Location") == location)
                                and (response.getheader("WWW-Authenticate") is not None) == (status == 401)
                                and (body is None or received == body)):
                            return
                except (OSError, http.client.HTTPException):
                    pass
                if attempt < 29:
                    time.sleep(0.1)
            raise AssertionError("Real TLS endpoint did not return the expected redirect/pass-through result: "
                                 + method + " " + path + " " + str(status))

        def run(action, fields=None, fail=False):
            payload = dict(action=action, requestId=str(uuid.uuid4()), **(fields or {}))
            output = subprocess.run([str(installed_helper)], input=json.dumps(payload).encode(),
                                    capture_output=True, timeout=60)
            result = json.loads(output.stdout)
            assert bool(output.returncode) == fail, result
            if not fail:
                assert result["action"] == action and result["requestId"] == payload["requestId"]
            return result

        def route():
            return dict(name="notes", hostname="notes.example.com", wildcardDomain="example.com",
                        upstream="127.0.0.1:18444", upstreamScheme="https",
                        upstreamCaFile="/etc/caddy/trust/backend.pem", allowedCidrs=["127.0.0.1/32"],
                        expectedSha256=hashlib.sha256(caddyfile.read_bytes()).hexdigest())

        probe(404, b"fixture-baseline")
        assert run("inspect")["serviceActive"] is True
        planned = run("plan", route())
        assert planned["validated"] and caddyfile.read_bytes() == original
        applied = run("apply", route())
        assert applied["changed"] and Path(applied["backupPath"]).read_bytes() == original
        probe(200, b"fixture-backend-ok")
        assert run("apply", route())["changed"] is False
        good = caddyfile.read_bytes()
        denied = route()
        denied["allowedCidrs"] = ["192.0.2.0/24"]
        run("apply", denied)
        probe(403, b"Forbidden")
        # Caddy preserves address families: neither an IPv4-mapped IPv6
        # prefix nor half of IPv6 may accidentally admit this IPv4 client.
        for prefix in ("::ffff:0:0/96", "::/1"):
            denied_family = route()
            denied_family["allowedCidrs"] = [prefix]
            run("apply", denied_family)
            probe(403, b"Forbidden")
        run("apply", route())
        probe(200, b"fixture-backend-ok")
        # rootRedirect under real Caddy: redir sorts before respond in a handle,
        # so only the matcher's own remote_ip keeps excluded clients at 403.
        html = {"Accept": "text/html,application/xhtml+xml"}
        upgrade = dict(html, Connection="Upgrade", Upgrade="websocket",
                       **{"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.b64encode(b"the sample nonce").decode()})
        run("apply", dict(route(), rootRedirect="/dashboard"))
        expect("GET", "/", html, 302, location="/dashboard")
        expect("GET", "/?x=1", html, 302, location="/dashboard")
        expect("GET", "/", {"Accept": "application/json"}, 200, body=b"fixture-backend-ok")
        expect("GET", "/", {}, 200, body=b"fixture-backend-ok")
        expect("HEAD", "/", html, 200)
        expect("POST", "/", dict(html, **{"Content-Length": "0"}), 200, body=b"fixture-backend-post")
        expect("GET", "/", upgrade, 200, body=b"fixture-upgrade-seen")
        expect("GET", "/dashboard", html, 200, body=b"fixture-backend-ok")
        run("apply", dict(route(), rootRedirect="/dashboard", allowedCidrs=["192.0.2.0/24"]))
        expect("GET", "/", html, 403, body=b"Forbidden")
        expect("GET", "/", upgrade, 403, body=b"Forbidden")
        expect("HEAD", "/", html, 403)
        expect("GET", "/dashboard", html, 403, body=b"Forbidden")
        # Dropping rootRedirect restores the exact earlier bytes and behaviour.
        run("apply", route())
        assert caddyfile.read_bytes() == good
        expect("GET", "/", html, 200, body=b"fixture-backend-ok")
        # basicAuth under real Caddy: 403 first, then login, then the redirect.
        auth = config / "auth"
        auth.mkdir(mode=0o750)
        os.chown(auth, 0, gid)
        password = uuid.uuid4().hex
        hashed = subprocess.run([str(installed), "hash-password"], input=password.encode() + b"\n",
                                check=True, capture_output=True, timeout=30).stdout
        hash_file = auth / "notes.hash"

        def write_hash(content, mode=0o640):
            hash_file.write_bytes(content)
            os.chown(hash_file, 0, gid)
            hash_file.chmod(mode)

        login = dict(basicAuth={"username": "owner", "hashFile": str(hash_file)},
                     rootRedirect="/dashboard", streamResponses=True)
        for content, mode in ((b"", 0o640), (password.encode(), 0o640), (hashed, 0o644)):
            write_hash(content, mode)
            refused = run("apply", dict(route(), **login), fail=True)
            assert refused["error"].startswith("Site notes.example.com: Login hash file") and password not in refused["error"]
            assert caddyfile.read_bytes() == good
        write_hash(hashed)
        assert hashed.strip().decode() not in run("apply", dict(route(), **login))["route"]
        assert hashed.strip() not in caddyfile.read_bytes()
        known_user = {"Authorization": "Basic " + base64.b64encode(("owner:" + password).encode()).decode()}
        wrong_user = {"Authorization": "Basic " + base64.b64encode(b"owner:wrong").decode()}
        for headers in ({}, html, upgrade, wrong_user):
            expect("GET", "/", headers, 401)
        expect("GET", "/", dict(html, **known_user), 302, location="/dashboard")
        expect("GET", "/dashboard", known_user, 200, body=b"fixture-backend-ok")
        expect("GET", "/", dict(upgrade, **known_user), 200, body=b"fixture-upgrade-seen")
        run("apply", dict(route(), **dict(login, allowedCidrs=["192.0.2.0/24"])))
        for headers in ({}, html, known_user, dict(upgrade, **known_user)):
            expect("GET", "/", headers, 403, body=b"Forbidden")
        run("apply", dict(route(), **login))
        protected = caddyfile.read_bytes()
        expect("GET", "/dashboard", {}, 401)
        # A failed reload restores and keeps the login.
        (state_dir / "fail-next-reload").touch()
        run("apply", dict(route(), **dict(login, streamResponses=False)), fail=True)
        assert not (state_dir / "fail-next-reload").exists() and caddyfile.read_bytes() == protected
        expect("GET", "/dashboard", {}, 401)
        expect("GET", "/dashboard", known_user, 200, body=b"fixture-backend-ok")
        # Change the password with the documented command (stdin, not a terminal).
        changed = uuid.uuid4().hex
        new_user = {"Authorization": "Basic " + base64.b64encode(("owner:" + changed).encode()).decode()}
        subprocess.run(["sh", "-ec", """
            new=$(mktemp /etc/caddy/auth/.new.XXXXXX)
            trap "rm -f $new" EXIT
            caddy hash-password >"$new"
            chown root:caddy "$new"
            chmod 0640 "$new"
            flock /etc/caddy/.swamp-caddy.lock mv -fT "$new" /etc/caddy/auth/notes.hash
            """], input=changed.encode() + b"\n", check=True, timeout=30,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert [entry.name for entry in auth.iterdir()] == ["notes.hash"]
        assert run("apply", dict(route(), **login))["changed"] is False
        expect("GET", "/dashboard", known_user, 401)
        expect("GET", "/dashboard", new_user, 200, body=b"fixture-backend-ok")
        # Another site's operation checks this site's file; this site can leave.
        other = dict(route(), name="other", hostname="other.example.com")
        hash_file.chmod(0o644)
        refused = run("apply", other, fail=True)
        assert refused["error"].startswith("Site notes.example.com: Login hash file")
        assert caddyfile.read_bytes() == protected
        # A failed removal must not put back a block with a changed file.
        trusted = hash_file.read_bytes()
        write_hash(hashed, 0o660)
        (state_dir / "fail-next-reload").touch()
        refused = run("remove", {key: route()[key] for key in ("name", "hostname", "wildcardDomain", "expectedSha256")}, fail=True)
        assert refused["error"].startswith("Site notes.example.com: Login hash file")
        assert "not rolled back" in refused["error"] and caddyfile.read_bytes() == original
        expect("GET", "/dashboard", known_user, 401)
        expect("GET", "/dashboard", new_user, 200, body=b"fixture-backend-ok")
        # The same removal again finishes: nothing changes on disk, Caddy reloads.
        assert run("remove", {key: route()[key] for key in ("name", "hostname", "wildcardDomain", "expectedSha256")})["changed"] is False
        expect("GET", "/dashboard", known_user, 404)
        write_hash(trusted)
        run("apply", dict(route(), **login))
        assert caddyfile.read_bytes() == protected
        expect("GET", "/dashboard", {}, 401)
        for damage in (lambda: None, hash_file.unlink):
            damage()
            run("remove", {key: route()[key] for key in ("name", "hostname", "wildcardDomain", "expectedSha256")})
            assert caddyfile.read_bytes() == original
            expect("GET", "/dashboard", new_user, 404)
            if hash_file.exists():
                run("apply", dict(route(), **login))
                assert caddyfile.read_bytes() == protected
                expect("GET", "/dashboard", {}, 401)
        run("apply", route())
        assert caddyfile.read_bytes() == good
        bad_trust = route()
        bad_trust["upstreamCaFile"] = "/etc/caddy/trust/unrelated.pem"
        run("apply", bad_trust)
        probe(502)  # A valid but wrong CA must NOT make the backend trusted.
        run("apply", route())
        probe(200, b"fixture-backend-ok")
        (state_dir / "fail-next-reload").touch()
        run("apply", denied, fail=True)
        assert caddyfile.read_bytes() == good
        probe(200, b"fixture-backend-ok")
        for unsupported in ({"arbitrary": "not-a-field"}, {"configPath": "/tmp/Caddyfile"}):
            run("inspect", unsupported, fail=True)
        assert caddyfile.read_bytes() == good
        removal = {key: value for key, value in route().items()
                   if key in ("name", "hostname", "wildcardDomain", "expectedSha256")}
        run("remove", removal)
        assert caddyfile.read_bytes() == original
        probe(404, b"fixture-baseline")
        removal["expectedSha256"] = hashlib.sha256(original).hexdigest()
        assert run("remove", removal)["changed"] is False
        command("systemctl", "stop", "caddy")
        assert run("inspect")["serviceActive"] is False
        print("PASS: real Caddy/systemd plan, verified upstream TLS, wrong-CA rejection, "
              "CIDR deny/allow and address-family isolation, root redirect allow/deny/pass-through, basic login order, refusals, rotation, rollback and removal as a separate service user, apply/idempotency, reload rollback, strict helper input, "
              "removal/idempotency and inactive inspection")
    finally:
        if unit.exists():
            subprocess.run(["systemctl", "stop", "caddy"], timeout=20, check=False)
            unit.unlink()
            command("systemctl", "daemon-reload")
        if backend is not None:
            backend.shutdown()
            backend.server_close()
        installed.unlink(missing_ok=True)
        installed_helper.unlink(missing_ok=True)
        shutil.rmtree(config, ignore_errors=True)
        if user_added:
            subprocess.run(["userdel", "caddy"], timeout=20, check=False)
        # userdel may already have removed the group of the same name.
        if group_added and any(entry.gr_name == "caddy" for entry in grp.getgrall()):
            command("groupdel", "caddy")
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
