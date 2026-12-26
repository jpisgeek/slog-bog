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
  release-rules.py live-blocks <key> <live source folder> <new root> <new file>...
      Print the live version for the review prompt, as changes from each live file
      to its new file. A live file with no new file, or with more change than text,
      is printed in full. Nothing is left out: the new file and the changes give
      back the live file exactly.
  release-rules.py prompt-fits <model> <prompt file>
      Exit 1 unless Codex offers Daybreak for the model and the prompt fits it.
  release-rules.py incomplete <verdict file>
      Print "yes" if the review says only that its input was incomplete, else "no".
  release-rules.py set-aside <verdict file> <reports folder>
      Rename an incomplete review, and the report made from it, to a name that no
      release step reads as a verdict. Print the new name.
  release-rules.py old-faults <verdict file> [<live source folder>]
      Check the findings table of a new review and print its old-fault rows.
      Without the folder the full rule applies, and one such row exits 1.
  release-rules.py rule <verdict file>
      Print the rule of a stored verdict: "full" or "update <live version>".
      Exit 1 if its first line and its findings do not agree.
"""
import datetime
import difflib
import hashlib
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
    whole = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z", text) if isinstance(text, str) else None
    try:
        time = datetime.datetime.strptime(whole.group(1), "%Y-%m-%dT%H:%M:%S")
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


def squeeze(text):
    return re.sub(r"\s+", " ", text).strip()


def manifest_field(text, field):
    """A plain or quoted value on one line. Any other YAML form gives None."""
    found = re.findall(r"^[\"']?%s[\"']?[ \t]*:(.*)$" % field, text, re.M)
    value = re.fullmatch(r"[ \t]*([\"']?)([@\w./-]+)\1[ \t]*(#.*)?", found[0]) if len(found) == 1 else None
    return value.group(2) if value else None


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
        name = manifest_field(text, "name")
        if name is None:
            stop("cannot read the name in an old manifest (blob %s)" % blob[:12])
        if name != package:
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
    def unreadable(error):
        stop("cannot read a folder of the live version: %s" % error.filename)
    files = {}
    for base, _, names in os.walk(source, onerror=unreadable):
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


def read_lines(path):
    """The exact text of a file, cut after each \\n only."""
    with open(path, "rb") as f:
        text = f.read().decode("utf-8")
    return text.split("\n")


def changes(old, new):
    """A unified diff without file names. The last item of each list is the text
    after the last \\n, so a missing newline at the end of a file shows as a change."""
    return list(difflib.unified_diff(old, new, lineterm=""))[2:]


def live_blocks(key, source, root, new_files):
    out, seen = [], {}
    for path in read_source(source):
        old = read_lines(os.path.join(source, path))
        same = next((p for p, lines in seen.items() if lines == old), None)
        seen.setdefault(path, old)
        if same is not None:
            out.append("=== %s LIVE COPY: %s has the same bytes as live file %s ===\n" % (key, path, same))
            continue
        # A pull puts files in folders by kind (models/, files/); the new file has none.
        inside = [f for f in new_files if f.split("/", 1)[-1] in (path, path.split("/", 1)[-1])]
        full = "\n".join(old)
        if len(inside) == 1:
            new = read_lines(os.path.join(root, inside[0]))
            if new == old:
                out.append("=== %s LIVE SAME: %s has the same bytes as new file %s ===\n" % (key, path, inside[0]))
                continue
            diff = "\n".join(changes(old, new))
            if len(diff) < len(full):
                out.append("=== %s LIVE DIFF: %s -> %s ===\n%s\n=== %s END LIVE DIFF ===\n"
                           % (key, path, inside[0], diff, key))
                continue
        out.append("=== %s LIVE FILE: %s ===\n%s\n=== %s END LIVE FILE ===\n" % (key, path, full, key))
    return "\n".join(out)


# A high estimate, because no public tokenizer is known to match the model. Two
# measured gate 6 runs used 3.6 and 3.9 bytes for each token (2026-12-26); this
# counts 2. Long runs with no space, such as base64, and bytes outside ASCII
# count 1 byte for each token.
DENSE = re.compile(rb"[^\s]{64,}|[\x80-\xff]+")
# Codex starts to cut its own context near 90% of the window; the answer and
# Codex's own instructions need room too.
USABLE_PERCENT = 90
RESERVED_TOKENS = 32000


def prompt_fits(model, prompt):
    done = subprocess.run(("codex", "debug", "models"), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        found = [m for m in json.loads(done.stdout)["models"] if m["slug"] == model]
        window = found[0]["context_window"]
        daybreak = found[0]["available_access_programs"]["daybreak_availability"]
    except (ValueError, KeyError, IndexError, TypeError):
        stop("Codex gives no context window or Daybreak state for the model %s" % model)
    if done.returncode != 0 or len(found) != 1 or type(window) is not int:
        stop("Codex gives no usable context window for the model %s" % model)
    if daybreak != "available":
        stop("the reviewer must support Daybreak, and Codex says %r for the model %s" % (daybreak, model))
    with open(prompt, "rb") as f:
        data = f.read()
    size, dense = len(data), sum(len(run) for run in DENSE.findall(data))
    tokens = dense + -(-(size - dense) // 2)
    limit = window * USABLE_PERCENT // 100 - RESERVED_TOKENS
    text = "the review prompt has %d bytes, about %d tokens (a high estimate); the limit for %s is %d tokens (its window is %d)" % (
        size, tokens, model, limit, window)
    if tokens > limit:
        stop("the prompt is too big. " + text)
    return text


SEVERITIES = ("block", "follow-up", "note", "operator-decision", "old-fault")
HEADINGS = ("Secrets & Security Review", "Findings", "Checked and clean",
            "Data written by this extension", "Adversarial report")
OLD_FAULT = re.compile(r"old[\s_-]*fault", re.I)


def findings(verdict):
    """The rows of the findings table, as lists of 6 cells. A row that cannot be read stops."""
    with open(verdict, encoding="utf-8") as f:
        text = f.read()
    if len(re.findall(r"^\s*[*_]*verdict[*_]*\s*:", text, re.M | re.I)) != 1:
        stop("the review must have exactly one verdict line")
    part = re.search(r"^## Findings[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not part or len(re.findall(r"^## Findings", text, re.M)) != 1:
        stop("the review must have exactly one Findings section")
    headings = re.findall(r"^##? (.*?)[ \t]*$", re.sub(r"```json.*?```", "", text, flags=re.S), re.M)
    if [h for h in headings if h not in HEADINGS]:
        stop("the review has a heading that is not in its format: %r" % headings)
    # Some reviews repeat text of the format. That text is not a finding.
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "review",
                           "secrets-security-pass.md"), encoding="utf-8") as f:
        format_text = squeeze(f.read())
    rows, clean = [], False
    for line in part.group(1).splitlines():
        if "|" not in line:
            if re.fullmatch(r"(none|no findings)\.?", line.strip(), re.I):
                clean = True
            elif line.strip() and (len(line.strip()) < 20 or squeeze(line) not in format_text):
                stop("cannot read this line of the findings: " + line.strip())
            continue
        # A pipe inside backticks, or after a backslash, is not a cell border.
        flat = re.sub(r"`[^`]*`", lambda q: q.group().replace("|", "\0"), line.strip()).replace("\\|", "\0")
        cells = [cell.replace("\0", "|").strip() for cell in flat.strip("|").split("|")]
        if all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            continue
        if len(cells) > 1 and cells[1].strip("*` ").lower() == "severity":
            continue
        if len(cells) != 6 or cells[1].strip("*` ") not in SEVERITIES:
            stop("cannot read this row of the findings: " + line.strip())
        cells[1] = cells[1].strip("*` ")
        rows.append(cells)
    if clean == bool(rows):
        stop("the findings must be a table with rows, or the one word none")
    for line in text.replace(part.group(1), "", 1).splitlines():
        if "|" in line and OLD_FAULT.search(line):
            stop("an old-fault is outside the Findings section: " + line.strip())
    if re.search(r"^verdict:\s*PASS\s*$", text, re.M) and any(row[1] == "block" for row in rows):
        stop("the review says PASS but has a block")
    return rows


def old_faults(verdict, source=None):
    rows = [row for row in findings(verdict) if row[1] == "old-fault"]
    if rows and source is None:
        stop("the review used old-fault, but the full rule applies")
    live = {squeeze(line) for text in (read_source(source).values() if rows else ())
            for line in text.splitlines()}
    for row in rows:
        if "MECHANICAL:" in " ".join(row):
            stop("a MECHANICAL failure always blocks, it cannot be an old fault: " + row[3])
        quotes = [squeeze(q) for q in re.findall(r"`([^`]+)`", row[4])]
        if not any(len(q) >= 12 and q in live for q in quotes):
            stop("the evidence of an old-fault quotes no full line of the live version: " + row[3])
    return ["| " + " | ".join(row) + " |" for row in rows]


# The fixed text for an incomplete input (review/secrets-security-pass.md). Every
# line of the review, every cell of its one finding and every field of its report
# must be that text and nothing more. Any other word can be a finding about the
# code, so the review is then a real FAIL.
INCOMPLETE = re.compile(r"^verdict:\s*FAIL \(incomplete input\)\s*$", re.M)
INPUT_CELLS = [re.compile(cell) for cell in (
    r"1", r"block", r"`?[\w./-]+:\d+`?",
    r"The review input was (?:truncated|incomplete)\."
    r"(?: The full published file set and all resource writes cannot be verified\.)?",
    r"`(?:…\d+ tokens truncated…|missing file: [\w./-]+)`",
    r"Provide the complete bordered input and request a new review\.")]
INPUT_NOTE = re.compile(r"(?:[\w./-]+(?::\d+)?: )?input (?:truncated|incomplete); "
                        r"cannot (?:verify|run mechanical (?:schema|name) checks)\.")
INPUT_LINE = re.compile("|".join((
    r"review-rule: (?:full|update of live version [\d.]+)", r"# Secrets & Security Review",
    r"extension: [\w@/-]+\s+version: [\d.]+", r"content-hash: [0-9a-f]{64}",
    r"reviewer: [\w.-]+(?: [\w.-]+)?\s+date: [\d-]+", r"verdict:\s*FAIL \(incomplete input\)",
    r"## (?:%s)" % "|".join(re.escape(h) for h in HEADINGS[1:]),
    r"\d\. (?:Secrets and identifying information|Credential handling|Transport and network|Untrusted input|"
    r"Supply chain|Documentation matches code|Data written): (?:not verified|see findings)\.",
    r"- Not verified\.")))


# One review from before the fixed text existed, by file name and full SHA-256.
# Gate 6 of hyperv 2026.12.26.1 got a prompt that was cut ("175070 tokens
# truncated"). Its only finding is the cut input, and each dimension of its report
# says "input truncated; cannot ...", so it judges no code. Its "Data written"
# section has free text, so the rule above cannot accept it. claude-studio read it
# and allowed this one exception on 2026-12-26. Do not add others: a review
# made now has the fixed text or it is a real FAIL.
INCOMPLETE_BEFORE_FIXED_TEXT = {
    "6c692136d5dd06ea5f72b990c9c9b25cd0052a7f31867b7583d31c13871e4333.md":
        "8092a78b249c0e026331f4fe56b6c9314657cffe9c49b85bd87cf447835db234",
}


def report_key(text):
    """A report as (extension, version, dimensions), or None if it cannot be read."""
    try:
        rep = json.loads(text)
        return rep["extension"], rep["version"], [
            (d["id"], {"n/a": "na"}.get(d["verdict"], d["verdict"]), d.get("note") or "") for d in rep["dimensions"]]
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def last_report(text):
    blocks = re.findall(r"```json[ \t]*\n(.*?)\n```", text, re.S)
    return report_key(blocks[-1]) if blocks else None


def incomplete(verdict):
    """True only when the review says that its input was incomplete, and no more."""
    with open(verdict, "rb") as f:
        data = f.read()
    if INCOMPLETE_BEFORE_FIXED_TEXT.get(os.path.basename(verdict)) == hashlib.sha256(data).hexdigest():
        return True
    text = data.decode("utf-8")
    if not INCOMPLETE.search(text):
        return False
    rows = findings(verdict)
    if len(rows) != 1 or not all(rule.fullmatch(cell) for rule, cell in zip(INPUT_CELLS, rows[0])):
        return False
    # findings() read the table. Each other line must be fixed text too.
    prose = re.sub(r"^```json[ \t]*\n.*?\n```[ \t]*$", "", text, count=1, flags=re.S | re.M)
    prose = re.sub(r"^## Findings[ \t]*\n.*?(?=^## |\Z)", "", prose, flags=re.S | re.M)
    if not all(INPUT_LINE.fullmatch(line.strip()) for line in prose.splitlines() if line.strip()):
        return False
    part = re.search(r"^## Findings[ \t]*\n(.*?)(?=^## |\Z)", text, re.S | re.M).group(1)
    if any(line.strip() and "|" not in line for line in part.splitlines()):
        return False
    if "```" not in text:
        return True
    report = last_report(text)
    if report is None or not report[2]:
        return False
    raw = json.loads(re.findall(r"```json[ \t]*\n(.*?)\n```", text, re.S)[-1])
    return set(raw) <= {"extension", "version", "reviewedAt", "dimensions"} and \
        re.fullmatch(r"@[\w-]+/[\w-]+", str(raw["extension"])) is not None and \
        re.fullmatch(r"[\d.]+", str(raw["version"])) is not None and \
        re.fullmatch(r"[\dTZ:.+-]+|<ISO-8601 timestamp>", str(raw.get("reviewedAt", "0"))) is not None and \
        all(set(d) <= {"id", "verdict", "note"} for d in raw["dimensions"]) and \
        all(re.fullmatch(r"[a-z-]+", str(i)) and v == "issue" and isinstance(note, str) and INPUT_NOTE.fullmatch(note)
            for i, v, note in report[2])


def set_aside(verdict, reports):
    if not incomplete(verdict):
        stop("this review is a verdict, it cannot be set aside: " + verdict)
    time = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = "%s.incomplete-%s" % (re.sub(r"\.md(\.tmp)?$", "", verdict), time)
    if os.path.lexists(base + ".md") or os.path.lexists(base + ".json"):
        stop("there is already a record with the name " + base)
    # publish.sh writes a report only with a verdict file, so a new answer (.tmp) has
    # none. The report of an old verdict file has its extension, version and
    # dimensions. incomplete() proved that each dimension says only "cannot verify",
    # so a report that matches holds no review of any code.
    with open(verdict, encoding="utf-8") as f:
        ours = last_report(f.read())
    found = []
    if ours and verdict.endswith(".md") and os.path.isdir(reports):
        for name in sorted(os.listdir(reports)):
            with open(os.path.join(reports, name), encoding="utf-8") as f:
                if report_key(f.read()) == ours:
                    found.append(os.path.join(reports, name))
    if len(found) > 1:
        stop("more than one report matches this review: " + ", ".join(found))
    if found:
        os.rename(found[0], base + ".json")
    os.rename(verdict, base + ".md")
    return base + ".md"


def rule(verdict):
    with open(verdict, encoding="utf-8") as f:
        text = f.read()
    first = text.split("\n", 1)[0]
    update = re.fullmatch(r"review-rule: update of live version (\d+(?:\.\d+)*)", first)
    if update:
        findings(verdict)
        return "update " + update.group(1)
    if first == "review-rule: full":
        old_faults(verdict)
    elif re.search(r"review-rule", text, re.I) or OLD_FAULT.search(text):
        stop("the verdict does not name its rule on line 1")
    # Else a verdict from before 2026-12-25. Those all used the full rule.
    return "full"


def main(args):
    if args[:1] == ["state"] and len(args) == 2:
        print(state(args[1]))
    elif args[:1] == ["republish"] and len(args) == 4:
        republish(*args[1:])
    elif args[:1] == ["live-source"] and len(args) == 4:
        print(live_source(*args[1:]))
    elif args[:1] == ["live-blocks"] and len(args) > 4:
        sys.stdout.buffer.write((live_blocks(args[1], args[2], args[3], args[4:]) + "\n").encode())
    elif args[:1] == ["prompt-fits"] and len(args) == 3:
        print(prompt_fits(*args[1:]))
    elif args[:1] == ["incomplete"] and len(args) == 2:
        print("yes" if incomplete(args[1]) else "no")
    elif args[:1] == ["set-aside"] and len(args) == 3:
        print(set_aside(*args[1:]))
    elif args[:1] == ["old-faults"] and len(args) in (2, 3):
        for row in old_faults(*args[1:]):
            print(row)
    elif args[:1] == ["rule"] and len(args) == 2:
        print(rule(args[1]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
