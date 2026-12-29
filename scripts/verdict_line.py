#!/usr/bin/env python3
"""What a review says. The one reader of a verdict, for new, kept and committed reviews.

  verdict_line.py <file>    print PASS, FAIL, or nothing if the text says neither clearly

FAIL wins: one line that says FAIL is enough, in any decoration. PASS needs exactly one
verdict line in the whole text, and that line is "verdict: PASS".
"""
import re
import sys

# A line of the JSON report ("verdict": "pass") is no verdict line of the review.
LINE = re.compile(r"^[^\w\n]*verdict[^\w\n\"]*:.*$", re.M | re.I)


def says(text):
    lines = LINE.findall(text)
    if any(re.match(r"[^\w]*FAIL", line.split(":", 1)[1], re.I) for line in lines):
        return "FAIL"
    if len(lines) == 1 and re.fullmatch(r"verdict:[ \t]*PASS\s*", lines[0]):
        return "PASS"
    return ""


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        print(says(f.read()))
