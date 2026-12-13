import json
import os
import re

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
JSON_TYPES = {"null", "boolean", "object", "array", "number", "integer", "string"}
UNSAFE_NAME_RE = re.compile(r"(shell|bash|command|cmd|exec|url|uri|path|file)", re.I)


def finding(rule, severity, message, path):
    return {"rule": rule, "severity": severity, "message": message, "path": path}


def unwrap_tool(obj):
    if isinstance(obj, dict) and obj.get("type") == "function" and isinstance(obj.get("function"), dict):
        return obj["function"]
    return obj


def lint_schema(schema, path="schema"):
    findings = []
    if not isinstance(schema, dict):
        return [finding("TS000", "error", "schema must be an object", path)]
    schema_type = schema.get("type")
    if schema_type is not None and schema_type not in JSON_TYPES:
        findings.append(finding("TS001", "error", "unsupported JSON Schema type {!r}".format(schema_type), path + ".type"))
    properties = schema.get("properties")
    if properties is not None and not isinstance(properties, dict):
        findings.append(finding("TS002", "error", "properties must be an object", path + ".properties"))
    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(x, str) for x in required):
        findings.append(finding("TS003", "error", "required must be a list of strings", path + ".required"))
        required = []
    if isinstance(properties, dict):
        for name in required:
            if name not in properties:
                findings.append(finding("TS004", "error", "required property '{}' is not declared".format(name), path + ".required"))
        for name, child in properties.items():
            child_path = path + ".properties." + name
            if isinstance(child, dict):
                if "type" not in child and "$ref" not in child and "anyOf" not in child and "oneOf" not in child:
                    findings.append(finding("TS005", "warning", "property '{}' has no type or schema composition".format(name), child_path))
                if not child.get("description"):
                    findings.append(finding("TS006", "warning", "property '{}' is missing a description".format(name), child_path + ".description"))
                if child.get("type") == "string" and UNSAFE_NAME_RE.search(name) and not child.get("enum") and not child.get("pattern"):
                    findings.append(finding("TS007", "warning", "sensitive string property '{}' is unconstrained".format(name), child_path))
                findings.extend(lint_schema(child, child_path))
    return findings


def lint_tool(tool, path="tool"):
    tool = unwrap_tool(tool)
    findings = []
    name = tool.get("name") if isinstance(tool, dict) else None
    if not isinstance(name, str) or not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$", name):
        findings.append(finding("TS100", "error", "tool name must start with a letter and contain only letters, digits, hyphen or underscore", path + ".name"))
    description = tool.get("description") if isinstance(tool, dict) else None
    if not isinstance(description, str) or len(description.strip()) < 20:
        findings.append(finding("TS101", "warning", "tool description should explain when and how to use it", path + ".description"))
    schema = tool.get("parameters", tool.get("inputSchema")) if isinstance(tool, dict) else None
    if not isinstance(schema, dict):
        findings.append(finding("TS102", "error", "tool must have a parameters or inputSchema object", path))
    else:
        findings.extend(lint_schema(schema, path + ".parameters"))
    return findings


def load_tools(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return data["tools"]
    return [data]


def lint_file(path):
    findings = []
    for index, tool in enumerate(load_tools(path)):
        findings.extend(lint_tool(tool, path + "#tool[{}]".format(index)))
    return findings


def severity_at_least(value, threshold):
    return SEVERITY_ORDER.get(value, 0) >= SEVERITY_ORDER.get(threshold, 99)
