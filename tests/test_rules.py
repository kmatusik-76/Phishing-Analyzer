import unittest

from analyzer.rules import rule_reply_to_mismatch
from analyzer.rules import (
    rule_auth_failed,
    rule_double_extension,
    rule_executable_attachment,
    rule_ip_link,
    rule_link_text_mismatch,
    rule_macro_attachment,
    rule_reply_to_mismatch,
    rule_return_path_mismatch,
    rule_shortened_link,
)

def att(filename):
    return {"filename": filename, "content_type": "application/octet-stream", "size": 100}


def addr(address):
    return {"address": address, "domain": address.rpartition("@")[2]}

def anchor(text, url):
    return {"text": text, "url": url}


class TestRuleReplyToMismatch(unittest.TestCase):
    def test_different_domains_are_reported(self):
        finding = rule_reply_to_mismatch(
            {
                "From": addr("support@secure-bank.invalid"),
                "Reply-To": addr("help.desk@other-domain.invalid"),
                "Return-Path": None,
            }
        )
        self.assertEqual(finding["rule"], "reply_to_mismatch")
        self.assertEqual(finding["score"], 20)
        self.assertIn("other-domain.invalid", finding["detail"])

    def test_same_domain_is_not_reported(self):
        self.assertIsNone(
            rule_reply_to_mismatch(
                {"From": addr("a@bank.invalid"), "Reply-To": addr("b@bank.invalid")}
            )
        )

    def test_subdomain_is_not_reported(self):
        self.assertIsNone(
            rule_reply_to_mismatch(
                {"From": addr("a@bank.invalid"), "Reply-To": addr("b@support.bank.invalid")}
            )
        )

    def test_lookalike_suffix_is_reported(self):
        self.assertIsNotNone(
            rule_reply_to_mismatch(
                {"From": addr("a@bank.invalid"), "Reply-To": addr("b@evilbank.invalid")}
            )
        )

    def test_missing_reply_to_is_not_reported(self):
        self.assertIsNone(
            rule_reply_to_mismatch({"From": addr("a@bank.invalid"), "Reply-To": None})
        )

class TestRuleReturnPathMismatch(unittest.TestCase):
    def test_different_domains_are_reported(self):
        finding = rule_return_path_mismatch(
            {
                "From": addr("support@secure-bank.invalid"),
                "Reply-To": None,
                "Return-Path": addr("bounce@mailer-xyz.invalid"),
            }
        )
        self.assertEqual(finding["rule"], "return_path_mismatch")
        self.assertEqual(finding["score"], 10)
        self.assertIn("mailer-xyz.invalid", finding["detail"])

    def test_subdomain_is_not_reported(self):
        self.assertIsNone(
            rule_return_path_mismatch(
                {"From": addr("a@bank.invalid"), "Return-Path": addr("bounce@mail.bank.invalid")}
            )
        )

    def test_missing_return_path_is_not_reported(self):
        self.assertIsNone(
            rule_return_path_mismatch({"From": addr("a@bank.invalid"), "Return-Path": None})
        )

class TestRuleAuthFailed(unittest.TestCase):
    def test_dmarc_fail_is_reported(self):
        finding = rule_auth_failed({"spf": "pass", "dkim": "none", "dmarc": "fail"})
        self.assertEqual(finding["rule"], "auth_failed")
        self.assertEqual(finding["score"], 30)
        self.assertIn("dmarc=fail", finding["detail"])

    def test_scores_of_several_failures_are_added(self):
        finding = rule_auth_failed({"spf": "softfail", "dkim": "fail", "dmarc": "fail"})
        self.assertEqual(finding["score"], 30 + 5 + 15)
        self.assertIn("spf=softfail", finding["detail"])
        self.assertIn("dkim=fail", finding["detail"])

    def test_all_pass_is_not_reported(self):
        self.assertIsNone(rule_auth_failed({"spf": "pass", "dkim": "pass", "dmarc": "pass"}))

    def test_missing_results_are_not_reported(self):
        self.assertIsNone(rule_auth_failed({"spf": None, "dkim": None, "dmarc": None}))

class TestRuleIpLink(unittest.TestCase):
    def test_ip_link_is_reported(self):
        finding = rule_ip_link(["http://192.168.4.20/login"])
        self.assertEqual(finding["rule"], "ip_link")
        self.assertEqual(finding["score"], 25)
        self.assertIn("192.168.4.20", finding["detail"])

    def test_domain_link_is_not_reported(self):
        self.assertIsNone(rule_ip_link(["https://bank.invalid/login"]))

    def test_no_links_is_not_reported(self):
        self.assertIsNone(rule_ip_link([]))

    def test_only_ip_links_are_listed(self):
        finding = rule_ip_link([
            "http://192.168.4.20/login",
            "https://bank.invalid/help",
        ])
        self.assertIn("192.168.4.20", finding["detail"])
        self.assertNotIn("bank.invalid", finding["detail"])

class TestRuleShortenedLink(unittest.TestCase):
    def test_shortener_is_reported(self):
        finding = rule_shortened_link(["https://bit.ly/3xYz"])
        self.assertEqual(finding["rule"], "shortened_link")
        self.assertEqual(finding["score"], 15)
        self.assertIn("bit.ly/3xYz", finding["detail"])

    def test_shortener_subdomain_is_reported(self):
        self.assertIsNotNone(rule_shortened_link(["https://www.bit.ly/3xYz"]))

    def test_lookalike_domain_is_not_reported(self):
        self.assertIsNone(rule_shortened_link(["https://notbit.ly/page"]))

    def test_normal_link_is_not_reported(self):
        self.assertIsNone(rule_shortened_link(["https://bank.invalid/login"]))

    def test_no_links_is_not_reported(self):
        self.assertIsNone(rule_shortened_link([]))

class TestRuleLinkTextMismatch(unittest.TestCase):
    def test_different_domain_is_reported(self):
        finding = rule_link_text_mismatch(
            [anchor("https://bank.invalid/login", "https://evil.invalid/steal")]
        )
        self.assertEqual(finding["rule"], "link_text_mismatch")
        self.assertEqual(finding["score"], 30)
        self.assertIn("bank.invalid -> evil.invalid", finding["detail"])

    def test_text_without_scheme_is_reported(self):
        self.assertIsNotNone(
            rule_link_text_mismatch([anchor("bank.invalid", "https://evil.invalid")])
        )

    def test_same_domain_is_not_reported(self):
        self.assertIsNone(
            rule_link_text_mismatch(
                [anchor("https://bank.invalid", "https://bank.invalid/login?x=1")]
            )
        )

    def test_subdomain_is_not_reported(self):
        self.assertIsNone(
            rule_link_text_mismatch([anchor("bank.invalid", "https://www.bank.invalid")])
        )

    def test_plain_text_is_not_reported(self):
        self.assertIsNone(
            rule_link_text_mismatch([anchor("Click here", "https://evil.invalid")])
        )

    def test_no_links_is_not_reported(self):
        self.assertIsNone(rule_link_text_mismatch([]))

class TestRuleExecutableAttachment(unittest.TestCase):
    def test_exe_is_reported(self):
        finding = rule_executable_attachment([att("update.exe")])
        self.assertEqual(finding["rule"], "executable_attachment")
        self.assertEqual(finding["score"], 40)
        self.assertIn("update.exe", finding["detail"])

    def test_uppercase_extension_is_reported(self):
        self.assertIsNotNone(rule_executable_attachment([att("UPDATE.EXE")]))

    def test_pdf_is_not_reported(self):
        self.assertIsNone(rule_executable_attachment([att("invoice.pdf")]))

    def test_missing_filename_is_not_reported(self):
        self.assertIsNone(rule_executable_attachment([att(None)]))


class TestRuleDoubleExtension(unittest.TestCase):
    def test_pdf_exe_is_reported(self):
        finding = rule_double_extension([att("invoice.pdf.exe")])
        self.assertEqual(finding["rule"], "double_extension")
        self.assertEqual(finding["score"], 30)
        self.assertIn("invoice.pdf.exe", finding["detail"])

    def test_single_extension_is_not_reported(self):
        self.assertIsNone(rule_double_extension([att("update.exe")]))

    def test_dotted_name_is_not_reported(self):
        self.assertIsNone(rule_double_extension([att("Jan.Kowalski.exe")]))

    def test_double_document_extension_is_not_reported(self):
        self.assertIsNone(rule_double_extension([att("backup.pdf.zip")]))


class TestRuleMacroAttachment(unittest.TestCase):
    def test_docm_is_reported(self):
        finding = rule_macro_attachment([att("order.docm")])
        self.assertEqual(finding["rule"], "macro_attachment")
        self.assertEqual(finding["score"], 20)
        self.assertIn("order.docm", finding["detail"])

    def test_old_excel_is_reported(self):
        self.assertIsNotNone(rule_macro_attachment([att("report.xls")]))

    def test_docx_is_not_reported(self):
        self.assertIsNone(rule_macro_attachment([att("report.docx")]))

    def test_no_attachments_is_not_reported(self):
        self.assertIsNone(rule_macro_attachment([]))


if __name__ == "__main__":
    unittest.main()
