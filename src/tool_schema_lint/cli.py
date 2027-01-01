import argparse
import json
import sys
from .core import lint_path, severity_at_least


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tool-schema-lint")
    sub = parser.add_subparsers(dest="command", required=True)
    lint = sub.add_parser("lint")
    lint.add_argument("path")
    lint.add_argument("--json", dest="json_out")
    lint.add_argument("--fail-on", choices=["warning", "error"])
    args = parser.parse_args(argv)
    findings = lint_path(args.path, exclude=args.json_out)
    if args.json_out:
        open(args.json_out, "w", encoding="utf-8").write(json.dumps(findings, indent=2) + "\n")
    print(json.dumps(findings, indent=2))
    if args.fail_on and any(severity_at_least(x["severity"], args.fail_on) for x in findings):
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
