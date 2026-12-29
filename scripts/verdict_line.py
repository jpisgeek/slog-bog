#!/usr/bin/env python3
"""What a review says. The one reader of a verdict, for new, kept and committed reviews.

  verdict_line.py <file>    print PASS, FAIL, or nothing if the text says neither clearly

PASS: exactly one verdict line, exactly "verdict: PASS", and no other line with both
"verdict" and "FAIL". FAIL: a verdict line that says FAIL, in any quotes, case or line
end; it wins over a PASS. Everything else is no verdict. Two texts do not count: the JSON
report of the review, and one sentence of our own review form that reviews repeat.
"""
import json
import re
import sys

FORM_SENTENCE = "verdict is FAIL if any finding is block, or if input was incomplete."
LINE = re.compile(r"[\W_]*verdict[\W_]*:(.*)", re.I)
FAIL_LINE = re.compile(r"[\W_]*verdict[\W_]*fail", re.I)
REPORT = {"extension", "version", "reviewedAt", "dimensions"}
RECEIPT = {"rule", "hash", "coverage", "parts"}


def once(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("a key appears twice")
    return dict(pairs)


def is_report(block):
    try:
        data = json.loads(block, object_pairs_hook=once)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    if set(data) == RECEIPT:  # A review in parts. review_parts.py judges each part.
        return True
    rows = data.get("dimensions")
    return set(data) <= REPORT and isinstance(rows, list) and all(
        isinstance(row, dict) and "fail" not in str(row.get("verdict")).lower() and
        not any("verdict" in key.lower() and key != "verdict" for key in row) for row in rows)


def own_lines(text):
    """The lines of the review itself: without its report (the last JSON block) and the sentence."""
    blocks = list(re.finditer(r"```json[ \t]*\n(.*?)\n```", text, re.S))
    if blocks and is_report(blocks[-1][1]):
        text = text[:blocks[-1].start()] + text[blocks[-1].end():]
    return text.replace(FORM_SENTENCE, " ").splitlines()


def verdict_lines(text):
    return [line for line in own_lines(text) if LINE.match(line)]


def says(text):
    lines = verdict_lines(text)
    for line in own_lines(text):
        rest = LINE.match(line)
        if FAIL_LINE.match(line) or rest and "fail" in rest[1].lower() and "pass" not in rest[1].lower():
            return "FAIL"
    exact = text.split("\n").count("verdict: PASS")
    talk = [line for line in own_lines(text) if "verdict" in line.lower() and "fail" in line.lower()]
    if exact == 1 and lines == ["verdict: PASS"] and not talk:
        return "PASS"
    # Without a PASS there is nothing to weigh: "Final verdict: FAIL" in a sentence is a FAIL too.
    if not exact and any(re.search(r"verdict[\W_]*fail", line, re.I) for line in talk):
        return "FAIL"
    return ""


def names_hash(text, digest):
    """One line names the content hash, in exactly this form."""
    lines = [line for line in text.splitlines() if re.match(r"[\W_]*content[-_ ]?hash[\W_]*:", line, re.I)]
    want = "content-hash: " + digest
    return lines == [want] and text.split("\n").count(want) == 1


def read(path):
    """The text with its own line ends."""
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return f.read()


if __name__ == "__main__":
    print(says(read(sys.argv[1])))
