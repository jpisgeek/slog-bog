#!/usr/bin/env python3
"""The registry and review-rule checks of publish.sh. docs/publishing.md says why.

  release-rules.py state <package>
      Ask the registry about the package and print one line:
        missing            the registry does not have the name
        withdrawn <time>   the name is ours and has no version in any channel
        live <version>     this stable version is what people get now
      Any other answer, or no answer, exits 1.
  release-rules.py republish <package> <version> <withdrawn time>
      Exit 1 unless <version> is new: no ref in Git has a higher version of the
      package, and an equal version was first committed after the withdrawal.
  release-rules.py live-source <package> <version> <empty folder>
      Pull the live version from the registry into the folder, check it, and
      print the folder that holds its files. Exit 1 if anything is not as expected.
  release-rules.py old-faults <verdict file> [<live source folder>]
      Check and print the old-fault rows of a review. Without the folder the
      full rule applies, and one such row exits 1.
"""
import datetime
import json
import os
import re
import subprocess
import sys


def stop(message):
    sys.exit("release-rules: " + message)


def run(*cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)


def number(version):
    if not re.fullmatch(r"\d+(\.\d+)*", version):
        stop("cannot compare version %r" % version)
    return tuple(int(part) for part in version.split("."))


def when(text):
    try:
        time = datetime.datetime.strptime(text.split(".")[0].rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
    except (AttributeError, ValueError):
        stop("cannot read the time %r" % (text,))
    return time.replace(tzinfo=datetime.timezone.utc).timestamp()


def state(package):
    done = run("swamp", "extension", "info", package, "--json")
    text = done.stdout.decode(errors="replace")
    try:
        answer = json.loads(text)
    except ValueError:
        answer = None
    if done.returncode != 0:
        if answer == {"error": "Extension %s not found in the registry." % package}:
            return "missing"
    elif isinstance(answer, dict) and answer.get("name") == package and "error" not in answer:
        latest = [answer.get(key, "absent") for key in ("latestVersion", "latestRc", "latestBeta")]
        author = answer.get("author")
        if latest == [None, None, None] and isinstance(author, dict) and \
                "@%s" % author.get("username") == package.split("/")[0]:
            when(answer.get("updatedAt"))
            return "withdrawn " + answer["updatedAt"]
        if isinstance(latest[0], str) and latest[0] != "absent":
            number(latest[0])
            return "live " + latest[0]
    print(text[:400], file=sys.stderr)
    stop("the registry gave no usable answer about " + package)


def manifest_field(text, field):
    found = re.search(r"^%s:[ \t]*[\"']?([^\"'\s#]+)" % field, text, re.M)
    return found.group(1) if found else None


def git(*args, **kw):
    done = subprocess.run(("git",) + args, stdout=subprocess.PIPE, **kw)
    if done.returncode != 0:
        stop("git %s failed" % args[0])
    return done.stdout


def republish(package, version, withdrawn):
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        stop("this clone does not have the full Git history")
    ours, limit = number(version), when(withdrawn)
    # Every manifest that any ref ever had, in any folder, with its first commit time.
    first, time = {}, None
    log = git("log", "--all", "-m", "--raw", "--no-abbrev", "--no-renames", "--format=C %ct",
              "--", ":(glob)**/manifest.yaml").decode(errors="replace")
    for line in log.splitlines():
        if line.startswith("C "):
            time = int(line[2:])
        elif line.startswith(":"):
            blob = line.split()[3]
            if set(blob) != {"0"}:
                first[blob] = min(time, first.get(blob, time))
    for blob, time in first.items():
        text = git("cat-file", "blob", blob).decode(errors="replace")
        if manifest_field(text, "name") != package:
            continue
        old = manifest_field(text, "version")
        if old is None:
            stop("a manifest of %s in Git has no version (blob %s)" % (package, blob[:12]))
        if number(old) > ours:
            stop("Git has version %s, which is higher than %s" % (old, version))
        if number(old) == ours and time <= limit:
            stop("version %s is older than the withdrawal (%s): use a new version" % (version, withdrawn))


def live_source(package, version, folder):
    if os.listdir(folder):
        stop("the folder for the live version is not empty")
    env = {k: v for k, v in os.environ.items() if k != "SWAMP_EXTENSION_REVIEW_DIR"}
    if run("swamp", "repo", "init", "--tool", "none", cwd=folder, env=env).returncode != 0:
        stop("cannot make a temporary Swamp repo")
    done = run("swamp", "extension", "pull", "%s@%s" % (package, version), "--json", cwd=folder, env=env)
    if done.returncode != 0:
        stop("cannot pull %s@%s" % (package, version))
    # The pull prints several JSON objects. One of them is the integrity check.
    text, at, verified = done.stdout.decode(errors="replace"), 0, False
    while True:
        at = text.find("{", at)
        if at < 0:
            break
        try:
            item, at = json.JSONDecoder().raw_decode(text, at)
        except ValueError:
            at += 1
            continue
        verified = verified or item == {"integrity": "verified", "name": package, "version": version}
    if not verified:
        stop("the pull did not verify the integrity of %s@%s" % (package, version))
    source = os.path.join(folder, ".swamp", "pulled-extensions", *package.split("/"))
    try:
        with open(os.path.join(source, "manifest.yaml"), encoding="utf-8") as f:
            manifest = f.read()
    except (OSError, UnicodeDecodeError):
        stop("the pulled version has no readable manifest")
    if manifest_field(manifest, "name") != package or manifest_field(manifest, "version") != version:
        stop("the pulled manifest is not %s@%s" % (package, version))
    if not read_source(source):
        stop("the pulled version has no source")
    return source


def read_source(source):
    """Path to text, for each file of a pulled version. A file that is not text stops."""
    files = {}
    for base, _, names in os.walk(source):
        for name in sorted(names):
            path = os.path.join(base, name)
            if os.path.islink(path):
                stop("the live version has a link: " + name)
            try:
                with open(path, encoding="utf-8") as f:
                    files[os.path.relpath(path, source)] = f.read()
            except UnicodeDecodeError:
                stop("the live version has a file that is not text: " + name)
    return {path: files[path] for path in sorted(files)}


def old_faults(verdict, source=None):
    squeeze = lambda text: re.sub(r"\s+", " ", text).strip()
    with open(verdict, encoding="utf-8") as f:
        rows = [line.strip() for line in f
                if re.match(r"\s*\|[^|]*\|[\s*`]*old[- ]fault[\s*`]*\|", line, re.I)]
    if rows and source is None:
        stop("the review used old-fault, but the full rule applies")
    live = [squeeze(text) for text in read_source(source).values()] if rows else []
    for row in rows:
        if "MECHANICAL:" in row:
            stop("a MECHANICAL failure always blocks, it cannot be an old fault: " + row)
        quotes = [squeeze(q.replace("\\|", "|")) for q in re.findall(r"`([^`]+)`", row)]
        if not any(len(q) >= 12 and any(q in text for text in live) for q in quotes):
            stop("an old-fault row quotes no code of the live version: " + row)
    return rows


def main(args):
    if args[:1] == ["state"] and len(args) == 2:
        print(state(args[1]))
    elif args[:1] == ["republish"] and len(args) == 4:
        republish(*args[1:])
    elif args[:1] == ["live-source"] and len(args) == 4:
        print(live_source(*args[1:]))
    elif args[:1] == ["old-faults"] and len(args) in (2, 3):
        for row in old_faults(*args[1:]):
            print(row)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
