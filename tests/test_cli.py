import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from tool_schema_lint.core import lint_schema

class SchemaCliTests(unittest.TestCase):
    def test_union_types(self):
        self.assertEqual(lint_schema({"type":["string","null"]}), [])
        self.assertEqual(lint_schema({"type":["string", {}]})[0]["rule"], "TS001")
        self.assertEqual(lint_schema({"type":["string","string"]})[0]["rule"], "TS001")
        self.assertEqual(lint_schema({"properties":{"x":42}})[0]["rule"], "TS000")

    def test_directory_cli_reports_invalid_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nested").mkdir()
            (root / "nested" / "bad.json").write_text("wrong")
            (root / "valid.json").write_text(json.dumps({"name":"lookup","description":"Look up a requested item safely","parameters":{"type":"object","properties":{"name":{"type":["string","null"],"description":"Item name"}}}}))
            out = root / "report.json"
            out.write_text("not a tool")
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
            result = subprocess.run([sys.executable, "-m", "tool_schema_lint.cli", "lint", str(root),
                                     "--json", str(out), "--fail-on", "error"], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 1, result.stderr)
            findings = json.loads(result.stdout)
            self.assertEqual([x["rule"] for x in findings], ["TS010"])
            self.assertEqual(json.loads(out.read_text()), findings)
