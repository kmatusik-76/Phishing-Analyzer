import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from analyzer.__main__ import main

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample_01.eml"


def run(argv):
    """Run main() and capture what it prints. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestMain(unittest.TestCase):
    def test_markdown_is_the_default(self):
        code, out, _ = run([str(SAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("# Phishing analysis report", out)
        self.assertIn("HIGH (score: 60)", out)

    def test_json_format(self):
        code, out, _ = run([str(SAMPLE), "--format", "json"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["score"], 60)
        self.assertEqual(result["level"], "high")

    def test_missing_file_returns_error(self):
        code, out, err = run(["does-not-exist.eml"])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)


if __name__ == "__main__":
    unittest.main()