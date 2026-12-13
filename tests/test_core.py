import json
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tool_schema_lint.core import lint_file, lint_schema, lint_tool, severity_at_least

class ToolLintTests(unittest.TestCase):
    def test_required_missing(self):
        findings = lint_schema({"type":"object","properties":{},"required":["x"]})
        self.assertEqual(findings[0]["rule"], "TS004")

    def test_unsafe_unconstrained_property(self):
        findings = lint_schema({"type":"object","properties":{"command":{"type":"string","description":"shell command"}}})
        self.assertIn("TS007", {x["rule"] for x in findings})

    def test_openai_wrapper(self):
        tool = {"type":"function","function":{"name":"run_shell","description":"Run a validated shell command safely","parameters":{"type":"object","properties":{},"required":[]}}}
        findings = lint_tool(tool)
        self.assertFalse(any(x["severity"] == "error" for x in findings))
        self.assertTrue(severity_at_least("error", "warning"))

if __name__ == "__main__":
    unittest.main()
