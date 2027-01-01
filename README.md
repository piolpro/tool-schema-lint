# tool-schema-lint

Lint LLM function-calling and agent tool schemas for ambiguity, unsafe defaults and compatibility problems.

![CI](https://github.com/piolpro/tool-schema-lint/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

`tool-schema-lint` reviews JSON function/tool schemas before they are exposed to an agent. It catches ambiguity that causes bad calls, missing descriptions that weaken tool selection and unsafe permissive objects that hide validation errors.

## Features

- JSON Schema type/required/properties validation
- Missing or weak descriptions detection
- Dangerous unconstrained shell/path/network argument patterns
- OpenAI function-calling wrapper support
- Stable rule IDs and CI exit codes

## Install

```bash
pip install .
```

For development, clone the repository and run it directly:

```bash
python -m pip install -e .
```

## Quick start

```bash
tool-schema-lint lint tools.json --fail-on error
tool-schema-lint lint tools/ --json report.json
```

Directories are scanned recursively for JSON files in deterministic order. Unreadable or invalid JSON files are reported without stopping the scan, and the selected report output is excluded. JSON Schema type arrays (such as `["string", "null"]`) are supported.

## Test

```bash
python -m unittest discover -s tests -v
```

The core library uses only the Python standard library unless explicitly documented otherwise.

## License

MIT. See [LICENSE](LICENSE).
