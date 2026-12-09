import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

from analyzer.loader import load_eml
from analyzer.scoring import analyze, get_risk_level

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample_01.eml"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
CLEAN_SAMPLE = SAMPLES_DIR / "sample_02_clean.eml"
ATTACHMENT_SAMPLE = SAMPLES_DIR / "sample_03_attachment.eml"


def parse(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


class TestGetRiskLevel(unittest.TestCase):
    def test_zero_is_low(self):
        self.assertEqual(get_risk_level(0), "low")

    def test_below_medium_threshold_is_low(self):
        self.assertEqual(get_risk_level(29), "low")

    def test_medium_threshold(self):
        self.assertEqual(get_risk_level(30), "medium")

    def test_high_threshold(self):
        self.assertEqual(get_risk_level(60), "high")

    def test_very_high_score_is_high(self):
        self.assertEqual(get_risk_level(200), "high")


class TestAnalyze(unittest.TestCase):
    def test_sample_is_high_risk(self):
        result = analyze(load_eml(SAMPLE))
        self.assertEqual(result["score"], 60)
        self.assertEqual(result["level"], "high")
        self.assertEqual(
            [finding["rule"] for finding in result["findings"]],
            ["reply_to_mismatch", "return_path_mismatch", "auth_failed"],
        )

    def test_clean_message_is_low_risk(self):
        msg = parse(
            b"From: support@bank.invalid\n"
            b"Return-Path: <bounce@bank.invalid>\n"
            b"Authentication-Results: mx.bank.invalid; spf=pass; dkim=pass; dmarc=pass\n"
            b"Subject: Hello\n"
            b"\n"
            b"See https://bank.invalid/help\n"
        )
        result = analyze(msg)
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["findings"], [])

    def test_clean_sample_is_low_risk(self):
        result = analyze(load_eml(CLEAN_SAMPLE))
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["findings"], [])

    def test_attachment_sample_is_high_risk(self):
        result = analyze(load_eml(ATTACHMENT_SAMPLE))
        self.assertEqual(result["score"], 125)
        self.assertEqual(result["level"], "high")
        self.assertEqual(
            [finding["rule"] for finding in result["findings"]],
            ["ip_link", "link_text_mismatch", "executable_attachment", "double_extension"],
        )


if __name__ == "__main__":
    unittest.main()