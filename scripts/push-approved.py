"""Private gate 8 helper for publish.sh. Never retry a push."""
import base64
from contextlib import suppress
from collections import Counter
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, digest):
    data = Path(path).read_bytes()
    require(sha(data) == digest.lower(), "approval digest mismatch")
    facts = json.loads(data, object_pairs_hook=unique)
    require(facts["channel"] in ("stable", "beta", "rc"), "invalid channel")
    print(facts["channel"], base64.b64encode(data).decode())


def evidence(name, package, version, content):
    folder = Path("reviews", name)
    reports = folder / "swamp-extension-review"
    verdict = folder / (content + ".md")
    for path in (folder.parent, folder, reports, verdict):
        require(not path.is_symlink(), "linked review path")
    matches = []
    for path in reports.glob("*.json"):
        require(not path.is_symlink() and path.is_file(), "unsafe report")
        data = path.read_bytes()
        report = json.loads(data, object_pairs_hook=unique)
        if report["version"] == version:
            require(report["extension"] == package, "wrong report package")
            matches.append((path, sha(data)))
    require(len(matches) == 1, "need exactly one report for this version")
    return sha(verdict.read_bytes()), *matches[0]


def finish(output, name, package, version, channel, content, first, *files):
    dry = json.load(sys.stdin)
    verdict, report, report_hash = evidence(name, package, version, content)
    require((dry["name"], dry["version"]) == (package, version), "wrong dry run target")
    stem = re.sub(r"[^a-zA-Z0-9._-]", "_", package)
    require(report.name == stem + "-" + dry["contentHash"] + ".json", "wrong report hash")
    warnings = []
    for item in dry.get("warnings", {}).get("review", []):
        message = item["message"]
        require(item["ruleId"] == "adversarial-review-dimension-issue"
                and isinstance(message, str) and message.isprintable()
                and Path(item["file"]).resolve() == report.resolve(),
                "cannot match warning on screen")
        warnings.append(dict(ruleId=item["ruleId"], message=message))
    warnings.sort(key=lambda w: w["message"])
    if dry.get("unresolvedWarnings"):
        require(Counter(w["ruleId"] for w in dry["unresolvedWarnings"]) ==
                Counter(w["ruleId"] for w in warnings), "inconsistent unresolved warnings")
    state = subprocess.check_output(
        [sys.executable, "scripts/release-rules.py", "state", package], text=True).strip()
    require(not first or state == first, "first publish state changed")
    facts = dict(schema=1, name=name, package=package, version=version,
                 channel=channel, contentHash=content, registryState=state,
                 verdictSha256=verdict, reportSha256=report_hash,
                 files=list(files), warnings=warnings)
    if output:
        with tempfile.NamedTemporaryFile(dir=Path(output).parent, mode="w") as tmp:
            print(json.dumps(facts, indent=2), file=tmp)
            tmp.flush()
            # Atomic no-clobber publication, even if another writer won the race.
            os.link(tmp.name, output)
        return 0
    with os.fdopen(3) as snapshot:
        approved = json.loads(base64.b64decode(snapshot.read().split()[1]))
    require(type(approved["schema"]) is int, "invalid schema")
    approved["warnings"].sort(key=lambda w: w["message"])
    require(approved == facts, "approval no longer matches release")
    return push(facts, report, bool(first))


LOG = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z \[(INF|WRN)\] extension·push: (.*)")
DRIFT = ["Version drift warnings (non-blocking):",
         "  unable to check for version drift — no previously published version found in the registry (this is expected on first publish)"]
WARNING = "Continue with push despite warnings? [y/N] "


def quoted(value):
    # Deno.inspect prefers double quotes, then single quotes, then backticks.
    for quote in ['"', "'", "`"]:
        if quote not in value and (quote != "`" or "${" not in value):
            return quote + value.replace("\\", "\\\\") + quote
    return json.dumps(value, ensure_ascii=False)


def push(facts, report, expect_drift):
    ref = facts["package"] + "@" + facts["version"]
    channel = facts["channel"]
    final = f"Push {ref} to registry (channel: {channel})? [y/N] "
    details = [f"  y = publish {ref} to {channel} now", "  N = exit; nothing is pushed"]
    expected = Counter('  ["medium"] "Adversarial review" — ' + quoted(str(report))
                       + ": " + quoted(w["message"]) for w in facts["warnings"])
    deadline = time.monotonic() + 600
    master, slave = pty.openpty()
    child = None
    sent = confirmed = published = matched = False
    resolved = False
    pending = b""
    warnings, lines = [], []
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 100, 4096, 0, 0))
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        require(os.getenv("SLOG_BOG_PUBLISH_STOPPED") != "1", "publishing stopped")
        child = subprocess.Popen(["swamp", "extension", "push", facts["name"] + "/manifest.yaml",
                                  "--channel", channel, "--no-color", "--log-level", "info"],
                                 stdin=slave, stdout=slave, stderr=slave,
                                 env=dict(os.environ, NO_COLOR="1", COLUMNS="4096"))
        os.close(slave)
        slave = None
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([master], [], [], remaining)[0], "timeout")
            try:
                chunk = os.read(master, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                line = raw.removesuffix(b"\r").decode()
                log = LOG.fullmatch(line)
                if sent:
                    if log and log[1] == "INF":
                        if log[2].startswith("Pushed "):
                            require(not published and log[2] == "Pushed " + quoted(ref),
                                    "unexpected publication")
                            published = True
                        elif log[2].startswith("Channel: "):
                            require(published and log[2] == "Channel: " + quoted(channel),
                                    "unexpected channel")
                            matched = True
                    continue
                if log and not lines:
                    if not resolved:
                        require(log.groups() == ("INF", "Extension: " + quoted(ref)),
                                "unexpected resolved extension")
                        resolved = True
                    elif log[1] == "WRN":
                        warnings.append(log[2])
                    else:
                        require(not confirmed and not warnings and re.match(
                            r"^(Requested visibility: |License: |Description:|Repository: |"
                            r"Release Notes:|Platforms: |Labels: |Dependencies: |"
                            r"(Behaviors|Workflows|Vaults|Datastores|Reports|Webhooks|"
                            r"Skills|Apps|Additional files) \(\d+\):$|  )",
                            log[2]), "unknown push log")
                elif line:
                    lines.append(line)
                    require(lines == details[:len(lines)], "unknown push screen")
            require(len(pending) < 1048576, "oversized line")
            if pending == WARNING.encode():
                require(not sent and not confirmed and not lines and expected and
                        warnings[:1] == ["Extension review warnings:"] and
                        Counter(warnings[1:]) == expected, "warning mismatch")
                confirmed = True
                warnings.clear()
            elif pending == final.encode():
                require(resolved and not sent and lines == details and confirmed == bool(expected),
                        "unexpected final confirmation")
                require(not warnings or (warnings == DRIFT and
                        facts["registryState"].split()[0] in ("missing", "withdrawn")),
                        "unexpected warning for registry state")
                require(bool(warnings) == expect_drift, "drift differs from dry run 2")
                current = subprocess.check_output(
                    ["deno", "run", "--allow-read", "--allow-run", "scripts/content-hash.ts",
                     facts["name"] + "/manifest.yaml"], text=True,
                    timeout=max(0, deadline - time.monotonic()))
                require(current.rstrip("\n") == facts["contentHash"], "content changed before consent")
                require(os.getenv("SLOG_BOG_PUBLISH_STOPPED") != "1", "publishing stopped")
            else:
                require(not pending.endswith((b"[y/N] ", b"> ")), "unexpected prompt")
                continue
            require(os.write(master, b"y\n") == 2, "short write")
            sent = pending == final.encode()
            pending = b""
        if child.wait(timeout=max(0, deadline-time.monotonic())) == 0 and matched and not pending:
            return 0
        diagnose("push ended without confirmed success")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        diagnose(error)
    finally:
        for fd in (slave, master):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
        with suppress(OSError):
            if child and child.poll() is None:
                child.kill()
                child.wait()
    return 4 if sent else 3


def diagnose(error):
    # Avoid a buffered stderr flush at shutdown changing the upload status.
    with suppress(OSError):
        os.write(2, ("publish: " + " ".join(str(error).splitlines()) + "\n").encode(errors="replace"))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "read":
            read(*sys.argv[2:])
        elif sys.argv[1] == "finish":
            sys.exit(finish(*sys.argv[2:]))
        else:
            sys.exit(2)
    except (ValueError, KeyError, AttributeError, TypeError, OSError, subprocess.CalledProcessError) as error:
        diagnose(error)
        sys.exit(1)
