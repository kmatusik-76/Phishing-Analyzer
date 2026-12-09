import json
import unittest

from analyzer.report import to_json, to_markdown

RESULT = {
    "score": 30,
    "level": "medium",
    "findings": [
        {"rule": "auth_failed", "score": 30, "detail": "Failed authentication checks: dmarc=fail"},
    ],
}
EMPTY_RESULT = {"score": 0, "level": "low", "findings": []}


class TestToJson(unittest.TestCase):
    def test_json_can_be_read_back(self):
        self.assertEqual(json.loads(to_json(RESULT)), RESULT)

    def test_polish_characters_are_kept(self):
        result = {"score": 0, "level": "low", "findings": [], "note": "potwierdź"}
        self.assertIn("potwierdź", to_json(result))


class TestToMarkdown(unittest.TestCase):
    def test_shows_file_and_risk_level(self):
        report = to_markdown(RESULT, "mail.eml")
        self.assertIn("mail.eml", report)
        self.assertIn("MEDIUM (score: 30)", report)

    def test_finding_is_a_table_row(self):
        report = to_markdown(RESULT, "mail.eml")
        self.assertIn("| auth_failed | 30 | Failed authentication checks: dmarc=fail |", report)

    def test_no_findings_message(self):
        report = to_markdown(EMPTY_RESULT, "mail.eml")
        self.assertIn("No warning signs found.", report)
        self.assertNotIn("| Rule |", report)

    def test_pipe_in_detail_is_escaped(self):
        result = {
            "score": 25,
            "level": "low",
            "findings": [{"rule": "ip_link", "score": 25, "detail": "http://10.0.0.1/a|b"}],
        }
        self.assertIn(r"http://10.0.0.1/a\|b", to_markdown(result, "mail.eml"))


if __name__ == "__main__":
    unittest.main()