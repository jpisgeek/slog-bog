"""The one reader of a verdict. Run by the same public check as committed_reviews_test.py."""
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from verdict_line import FORM_SENTENCE, names_hash, read, says  # noqa: E402

PASS = "verdict: PASS\n"


def report(**change):
    data = {"extension": "@t/x", "version": "1", "dimensions": [{"id": "a", "verdict": "pass", "note": ""}]}
    data["dimensions"][0].update(change)
    return "```json\n" + json.dumps(data, indent=2) + "\n```\n"


class VerdictLine(unittest.TestCase):
    def test_a_fail_wins_in_any_form(self):
        for line in ('"verdict": FAIL', '"verdict": "FAIL"', "'Verdict' : fail", "`verdict: FAIL`", "**Verdict:** FAIL",
                     "__verdict__: _FAIL_", "> - verdict: FAIL (incomplete input)", "VERDICT:FAIL", "verdict\u00a0: \u201cFAIL\u201d",
                     "## Verdict: FAIL", "| verdict | FAIL |", "verdict - FAIL", "verdict: overall FAIL", "Verdict: overall FAIL (authentication bypass)",
                     "verdict: PASS | FAIL", "Verdict: failed", "Verdict: FAILURE", '{"verdict": "FAIL"}'):
            for end in ("\n", "\r\n", "\r", "\u2028"):
                self.assertEqual(says(PASS + line + end), "FAIL", line)
                self.assertEqual(says(line + end + PASS), "FAIL", line)
                self.assertEqual(says(line + end), "FAIL", line)

    def test_other_text_beside_a_pass_is_no_verdict(self):
        for line in ("The previous FAIL verdict was wrong.", "My final verdict: FAIL", "This verdict does not authorize a failed push.",
                     "Verdict: no failures found.", "Verdict: failsafe", "verdict: PASS", "Verdict: PASS", "verdict: unclear",
                     FORM_SENTENCE.replace("verdict", "Verdict"), FORM_SENTENCE.replace("block, or", "block or")):
            self.assertEqual(says(PASS + line + "\n"), "", line)

    def test_without_a_pass_a_fail_in_a_sentence_counts(self):
        self.assertEqual(says("My final verdict: FAIL\n"), "FAIL")
        self.assertEqual(says("The previous FAIL verdict was wrong.\n"), "")
        self.assertEqual(says(FORM_SENTENCE + "\n"), "")
        self.assertEqual(says("Verdict: no failures found.\n"), "")

    def test_only_the_exact_line_is_a_pass(self):
        self.assertEqual(says("text\n" + PASS + "more\n"), "PASS")
        self.assertEqual(says("verdict: PASS"), "PASS")
        for text in ("verdict: PASS\r\n", "verdict:PASS\n", " verdict: PASS\n", "verdict: PASS \n", "verdict: pass\n",
                     "**verdict: PASS**\n", "verdict: PASS (with notes)\n", "", "text\n"):
            self.assertEqual(says(text), "", repr(text))

    def test_the_sentence_of_our_form_does_not_count(self):
        self.assertIn(FORM_SENTENCE, (ROOT / "review/secrets-security-pass.md").read_text().splitlines())
        self.assertEqual(says(PASS + "above. " + FORM_SENTENCE + "\n"), "PASS")
        self.assertEqual(says(PASS + FORM_SENTENCE + " This verdict is FAIL.\n"), "")

    def test_only_the_real_report_does_not_count(self):
        self.assertEqual(says(PASS + report()), "PASS")
        self.assertEqual(says(PASS + report(note="The old verdict was FAIL.")), "PASS")
        self.assertEqual(says(PASS + report(verdict="fail")), "FAIL")
        self.assertNotEqual(says(PASS + report(note="", other_verdict="FAIL")), "PASS")
        self.assertEqual(says(PASS + '```json\n{\n"verdict": "FAIL"\n}\n```\n'), "FAIL")
        self.assertEqual(says(PASS + '```json\n{\n"verdict": "FAIL",\n"dimensions": []\n}\n```\n'), "FAIL")
        self.assertEqual(says(PASS + '```json\n{"dimensions": [\n{"id": "a",\n"verdict": "FAIL",\n"verdict": "pass"}]}\n```\n'), "FAIL")
        self.assertNotEqual(says(PASS + report(verdict="fail") + report()), "PASS")

    def test_the_hash_line(self):
        good = "a" * 64
        self.assertTrue(names_hash("x\ncontent-hash: " + good + "\n" + PASS, good))
        for text in ("", "content-hash: " + "b" * 64, "content-hash: " + good + "\r", "content-hash:  " + good, "content-hash: " + good + " ",
                     "**content-hash: " + good + "**", "content-hash: " + good + "\ncontent-hash: " + good,
                     "content-hash: " + good + "\nContent hash: " + "b" * 64):
            self.assertFalse(names_hash(text + "\n" + PASS, good), repr(text))

    def test_all_saved_passes_but_three_are_still_accepted(self):
        """The old rule read these as PASS. The three are for versions that main no longer has."""
        refused = set()
        for path in (ROOT / "reviews").glob("*/*.md"):
            text = read(path)
            if re.search(r"^verdict:\s*PASS\s*$", text, re.M) and (
                    says(text) != "PASS" or "review-parts:" not in text and not names_hash(text, path.stem)):
                refused.add(path.parent.name + "/" + path.name[:8])
        self.assertEqual(refused, {"hyperv/b97b89e3", "lima/a8d6046e", "video-pipeline/91a2f92b"})


if __name__ == "__main__":
    unittest.main()
