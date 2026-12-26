"""Gate 6 multipart prompts and the receipt checked on reuse and in CI."""
import difflib
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

rules = runpy.run_path(str(Path(__file__).with_name("release-rules.py")))
stop = rules["stop"]


def helper(manifest, *flags):
    return subprocess.check_output(["deno", "run", "--allow-read", "--allow-run",
                                    "scripts/content-hash.ts", manifest, *flags]).decode().strip()


def groups(manifest, graph, files):
    models = graph["models"]
    shared = {manifest} | {f for f in files if "_lib" in Path(f).parts[:-1]}
    result = {}
    for model in models:
        stem = Path(model).stem
        help_page = str(Path(manifest).with_name("README-" + stem + ".md"))
        # A compatibility model can import every other type. Stop traversal
        # at each type boundary. Its own part follows its imports instead.
        pending = [model] + [r for r in graph["reports"]
                             if stem in re.split("[-_]", Path(r).stem)]
        group = set()
        while pending:
            f = pending.pop()
            if f in group:
                continue
            group.add(f)
            pending.extend(d for d in graph["imports"].get(f, []) if d not in models)
        result[model] = sorted(group | shared | ({help_page} & files))
    extra = files.difference(shared, *result.values())
    if extra or not models:
        result["other"] = sorted(shared | extra)
    result["cross"] = sorted(shared.union(models))
    return result


def coverage(plan, data):
    rows = []
    for f, raw in sorted(data.items()):
        parts = [i for i, names in enumerate(plan.values(), 1) if f in names]
        if not parts:
            stop("no part covers " + f)
        rows.append(dict(file=f, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), parts=parts))
    return rows


def live_text(key, source, root, names, data, paths):
    # A former single-file model can move large unchanged runs into
    # several modules. Encode those runs as exact references in this prompt.
    def compact(path, old):
        if len("\n".join(old)) < 50000:
            return None
        matches = {}
        for f in names:
            new = data[f].decode().split("\n")
            for i, j, n in difflib.SequenceMatcher(None, old, new).get_matching_blocks():
                if n and sum(map(len, old[i:i+n])) > 120 and n > matches.get(i, (0,))[0]:
                    matches[i] = n, f, j
        lines, restored = [], []
        i = 0
        while i < len(old):
            if i in matches:
                n, f, j = matches[i]
                lines.append("=== %s COPY %s lines %d-%d ===" % (key, f, j+1, j+n))
                restored.extend(data[f].decode().split("\n")[j:j+n])
                i += n
            else:
                lines.append(old[i])
                restored.append(old[i])
                i += 1
        if restored != old:
            stop("live copy mismatch")
        if len("\n".join(lines)) >= len("\n".join(old)):
            return None
        return ("=== %s LIVE FILE: %s ===\n%s\n=== %s END LIVE FILE ===\n"
                % (key, path, "\n".join(lines), key))

    return rules["live_blocks"](key, source, root, names, paths, compact).encode()


def prompts(header, key, plan, root, data, source, tail, digest, binaries):
    live = {}
    if source:
        for path in rules["read_source"](source):
            live[path] = {f for f in data if f.split("/", 1)[-1] in (path, path.split("/", 1)[-1])}
    for i, (label, names) in enumerate(plan.items(), 1):
        other = sorted((set(data) - set(names)) | (binaries if label != "cross" else set()))
        note = (f"Part {i} of {len(plan)}. This input is part {i} of {len(plan)} of one review "
                f"of content hash {digest}.\n"
                f"These files are the whole scope of this part: {json.dumps(names)}.\n"
                f"Every other published file is reviewed in another part of this same review: {json.dumps(other)}.\n"
                "Do not report other files as missing. A file absent from this part's list is not a finding. "
                "Judge only the files here. Use the other paths only to understand imports. "
                "If a call to code not shown here matters for this part, name the call in a finding or a note.")
        if label == "cross" and binaries:
            note += " This part also reviews the binary inventory, without binary bytes."
        if source:
            note += " In LIVE FILE replace each keyed COPY line with the named new file's exact lines (1-based inclusive)."
        if label == "cross":
            note += (" Review only across parts: public types and arguments, host-wide locks,"
                     " credentials, the upload path and the upgrade step. Fill the report if requested.")
        buf = header + note.encode() + b"\n\n"
        for f in names:
            buf += ("=== %s FILE: %s ===\n" % (key, f)).encode() + data[f]
            buf += ("\n=== %s END FILE ===\n\n" % key).encode()
        # The stop rule needs the threat model even outside the README part.
        for f in sorted(data.keys() - set(names)):
            if Path(f).name == "README.md":
                threat = re.search(rb"^(?:#+[ \t]+|\*\*)Threat model.*?(?=^#+ |\Z)", data[f], re.M | re.S)
                if threat:
                    buf += ("=== %s THREAT MODEL EXCERPT: %s ===\n" % (key, f)).encode() + threat[0]
                    buf += ("\n=== %s END THREAT MODEL EXCERPT ===\n" % key).encode()
        if label == "cross":
            # Method arguments can be declared in imported modules.
            for f in sorted(data.keys() - set(names)):
                if f.endswith(".ts"):
                    for schema in re.findall(rb"^(?:export )?const \w*(?:Args|Schema)\w*\s*=.*?;[ \t]*$",
                                             data[f], re.M | re.S):
                        buf += ("=== %s SCHEMA EXCERPT: %s ===\n" % (key, f)).encode() + schema
                        buf += ("\n=== %s END SCHEMA EXCERPT ===\n" % key).encode()
        if source:
            paths = [p for p, targets in live.items() if targets.intersection(names) or
                     (not targets and label == "cross")]
            buf += live_text(key, source, root, names, data, paths) + b"\n"
        if label == "cross":
            buf += tail
        yield buf


def expected_files(manifest, graph):
    if not graph["appDirs"]:
        return set(graph["text"])
    # The release also reviews app sources outside the hashed dist payload.
    inventory = subprocess.check_output(["scripts/app-inventory.sh", Path(manifest).parent.name])
    return set(inventory.decode().splitlines()).union(graph["text"])


def passed(text, digest, rule):
    hashes = re.findall(r"^[ \t]*[*_`]*content[-_ ]hash[*_`]*[ \t]*:[^\n]*", text, re.M | re.I)
    if any(value.lower() != digest for value in re.findall(r"(?i)\b[0-9a-f]{64}\b", text)):
        return False
    if hashes != ["content-hash: " + digest] or re.findall(r"^verdict:.*$", text, re.M) != ["verdict: PASS"]:
        return False
    try:
        rows = rules["parse_findings"](text)
    except SystemExit as error:
        print(error, file=sys.stderr)
        return False
    return not any(row[1] == "old-fault" and rule == "full" for row in rows)


def receipt(rule, digest, rows, records):
    status = "PASS" if all(r["verdict"] == "PASS" for r in records) else "FAIL"
    body = json.dumps(dict(rule=rule, hash=digest, coverage=rows, parts=records),
                      ensure_ascii=False, indent=2)
    return "review-rule: %s\nreview-parts: 1\n```json\n%s\n```\nverdict: %s\n" % (rule, body, status)


def validate(text, verdict, graph=None, read=None):
    path = Path(verdict)
    manifest = path.parent.name + "/manifest.yaml"
    digest = path.stem
    if graph is None:
        graph = json.loads(helper(manifest, "--review-groups"))
        required = expected_files(manifest, graph)
    else:
        required = set(graph["text"])
    read = read or (lambda f: Path(f).read_bytes())
    try:
        obj = json.loads(text.split("\n", 3)[3].rsplit("\n```", 1)[0])
        rule, records = obj["rule"], obj["parts"]
        if not re.fullmatch(r"full|update of live version \d+(?:\.\d+)*", rule):
            stop("bad part rule")
        files = {row["file"] for row in obj["coverage"]}
        if files != required:
            stop("incomplete part coverage")
        plan = groups(manifest, graph, files)
        data = {f: read(f) for f in files}
        rows = coverage(plan, data)
        if len(records) != len(plan) or receipt(rule, digest, rows, records) != text:
            stop("invalid part receipt")
        for i, (label, names) in enumerate(plan.items(), 1):
            r = records[i-1]
            if (type(r["partIndex"]) is not int or type(r["bytes"]) is not int or
                    r["partIndex"] != i or r["label"] != label or r["files"] != names or
                    r["bytes"] != sum(len(data[f]) for f in names) or r["verdict"] != "PASS" or
                    r["sha256"] != hashlib.sha256(r["text"].encode()).hexdigest() or
                    not passed(r["text"], digest, rule)):
                stop("invalid part %d" % i)
    except (IndexError, KeyError, TypeError, ValueError, AttributeError):
        stop("malformed multipart verdict")


def review(model, manifest, digest, rule, key, prompt, root, source, dest, work, *files):
    def check():
        if helper(manifest) != digest:
            stop("content hash changed before the review or verdict")
    check()
    graph = json.loads(helper(manifest, "--review-groups"))
    if set(files) != expected_files(manifest, graph):
        stop("missing published file")
    data = {f: (Path(root) / f).read_bytes() for f in files}
    if any(Path(f).read_bytes() != data[f] for f in files):
        stop("scanned files differ from package")
    plan = groups(manifest, graph, set(files))
    rows = coverage(plan, data)
    whole = Path(prompt).read_bytes()
    header = whole[:whole.index(("=== %s FILE: " % key).encode())]
    tail = b""
    for kind in ("BINARY INVENTORY", "ADVERSARIAL SKELETON"):
        marker = ("=== %s %s" % (key, kind)).encode()
        if marker in whole:
            tail += whole[whole.index(marker):].split(("=== %s END %s ===" % (key, kind)).encode())[0]
            tail += ("=== %s END %s ===\n\n" % (key, kind)).encode()
    work = Path(work)
    binaries = set(helper(manifest, "--list-binary").splitlines()) if graph["appDirs"] else set()
    inputs = list(prompts(header, key, plan, root, data, source, tail, digest, binaries))
    for i, (label, names) in enumerate(plan.items(), 1):
        buf = inputs[i-1]
        for f in names:
            block = ("=== %s FILE: %s ===\n" % (key, f)).encode() + data[f] + ("\n=== %s END FILE ===\n" % key).encode()
            if block not in buf:
                stop("missing or changed file in prompt: " + f)
        path = work / "input"
        path.write_bytes(buf)
        print("part", i, label, rules["prompt_fits"](model, path), flush=True)
    for row in rows:
        print("coverage", json.dumps(row), flush=True)
    records, old = [], []
    for i, (label, names) in enumerate(plan.items(), 1):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            empty = Path(tmp) / "empty"
            subprocess.run(["git", "init", "-q", empty], check=True)
            out = Path(tmp) / "answer"
            check()
            rc = subprocess.run(["codex", "exec", "--model", model, "-c", "daybreak=true",
                                 "-c", "project_doc_max_bytes=0", "--ignore-user-config", "--ephemeral",
                                 "-s", "read-only", "--disable", "shell_tool", "--disable", "unified_exec",
                                 "--disable", "apps", "--disable", "plugins", "--disable", "remote_plugin",
                                 "--disable", "memories", "--cd", empty, "-o", out, "-"],
                                input=inputs[i-1], stdout=subprocess.DEVNULL).returncode
            raw = out.read_bytes() if out.is_file() else b""
            text = raw.decode(errors="replace")
            ok = not rc and text.encode() == raw and passed(text, digest, rule)
            if ok:
                try:
                    old.extend(rules["old_faults"](out, source or None))
                except SystemExit as error:
                    print(error, file=sys.stderr)
                    ok = False
            records.append(dict(partIndex=i, label=label, files=names, bytes=sum(len(data[f]) for f in names),
                                verdict="PASS" if ok else "FAIL", sha256=hashlib.sha256(raw).hexdigest(), text=text))
            if label == "cross":
                (work / "cross").write_bytes(raw)
    (work / "answers").write_text("\n".join(r["text"] for r in records))
    check()
    Path(dest).write_text(receipt(rule, digest, rows, records))
    (work / "old").write_text("\n".join(old))


if __name__ == "__main__":
    review(*sys.argv[1:])
