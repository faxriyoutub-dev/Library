from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass

from devdoctor.core.models import Severity

CREDENTIAL = re.compile(
    r"(?:password|passwd|api_?key|(?:jwt|client|access)_?secret|secret_?key|auth_?token|bot_?token|access_?token)$",
    re.I,
)
TOKEN = re.compile(
    r"\b(?:\d{5,}:[\w-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b"
)
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
SQL = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.I)
HTTP_CLIENTS = ("requests.", "httpx.", "urllib.request.", "aiohttp.")
PLACEHOLDER = {
    "example",
    "changeme",
    "change-me",
    "your-api-key",
    "your-token",
    "placeholder",
    "dummy",
}


@dataclass(frozen=True)
class Match:
    code: str
    title: str
    line: int
    recommendation: str
    severity: Severity = Severity.HIGH
    confidence: float = 0.95


def qualified(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return qualified(node.value) + "." + node.attr
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
    ):
        return qualified(node.value) + "." + node.slice.value
    return ""


def literal_parts(node: ast.AST) -> list[str]:
    return [
        part.value
        for part in ast.walk(node)
        if isinstance(part, ast.Constant) and isinstance(part.value, str)
    ]


def assignment(name: str, value: ast.AST, line: int) -> Iterator[Match]:
    upper = name.upper().replace("-", "_").split(".")[-1]
    strings = literal_parts(value)
    if (
        CREDENTIAL.search(upper)
        and isinstance(value, ast.Constant)
        and isinstance(value.value, str)
        and value.value.strip().lower() not in PLACEHOLDER
        and value.value.strip()
    ):
        yield Match(
            "SEC001",
            "Hardcoded credential",
            line,
            "Rotate the value and load it from a secret manager.",
        )
    if (
        upper in {"DEBUG", "FLASK_DEBUG"}
        and isinstance(value, ast.Constant)
        and value.value is True
    ):
        yield Match(
            "SEC002",
            "Debug mode enabled in code",
            line,
            "Use a production-safe default and configure debug locally.",
        )
    if upper == "ALLOWED_HOSTS" and "*" in strings:
        yield Match(
            "SEC003",
            "ALLOWED_HOSTS permits every host",
            line,
            "List only recognized application hostnames.",
        )
    if (
        upper in {"CORS_ORIGINS", "CORS_ALLOWED_ORIGINS", "ALLOW_ORIGINS", "ORIGINS"}
        and "*" in strings
    ) or (
        upper in {"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"}
        and isinstance(value, ast.Constant)
        and value.value is True
    ):
        yield Match(
            "SEC004",
            "CORS policy allows every origin",
            line,
            "Allow only the trusted browser origins that need access.",
        )
    if upper == "VERIFY" and isinstance(value, ast.Constant) and value.value is False:
        yield Match(
            "SEC009",
            "HTTP certificate verification is disabled",
            line,
            "Verify HTTPS certificates with a trusted CA.",
        )


def source_matches(content: str) -> Iterator[Match]:
    for expression, code, title in (
        (TOKEN, "SEC010", "Potential embedded API or bot token"),
        (PRIVATE, "SEC011", "Embedded private key marker"),
    ):
        for found in expression.finditer(content):
            yield Match(
                code,
                title,
                content.count("\n", 0, found.start()) + 1,
                "Revoke or rotate the credential and remove it from version control history.",
            )
    try:
        tree = ast.parse(content)
    except (SyntaxError, RecursionError) as exc:
        yield Match(
            "SEC012",
            "Python AST analysis was unavailable",
            getattr(exc, "lineno", None) or 1,
            "Verify Python syntax and scan with the project's Python version.",
            Severity.INFO,
            1,
        )
        return
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update((item.asname, item.name) for item in node.names if item.asname)
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            aliases.update(
                (item.asname or item.name, f"{node.module}.{item.name}") for item in node.names
            )
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                yield from assignment(qualified(target), node.value, node.lineno)
        if not isinstance(node, ast.Call):
            continue
        name = qualified(node.func)
        root, separator, member = name.partition(".")
        name = aliases.get(root, root) + separator + member
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            yield Match(
                "SEC005",
                "Dynamic Python execution",
                node.lineno,
                "Use data parsing or an explicit dispatch table.",
            )
        if (
            name.startswith("subprocess.")
            and any(
                keyword.arg == "shell"
                and (not isinstance(keyword.value, ast.Constant) or keyword.value.value is True)
                for keyword in node.keywords
            )
            or name in {"os.system", "os.popen"}
        ):
            yield Match(
                "SEC006",
                "Shell execution may be unsafe",
                node.lineno,
                "Pass a fixed executable and argument list with shell disabled.",
            )
        if node.args and name.rsplit(".", 1)[-1] in {
            "execute",
            "executemany",
            "raw",
            "text",
            "executescript",
        }:
            sql = node.args[0]
            if not isinstance(sql, ast.Constant) and SQL.search(" ".join(literal_parts(sql))):
                yield Match(
                    "SEC007",
                    "SQL is constructed dynamically",
                    node.lineno,
                    "Bind parameters through the database driver's parameter API.",
                    confidence=0.75,
                )
        if (
            name.startswith(HTTP_CLIENTS)
            and node.args
            and any(value.lower().startswith("http://") for value in literal_parts(node.args[0]))
        ):
            yield Match(
                "SEC008",
                "Unencrypted HTTP request",
                node.lineno,
                "Use HTTPS with certificate verification.",
                Severity.MEDIUM,
            )
        for keyword in node.keywords:
            if keyword.arg and (keyword.arg.lower() != "verify" or name.startswith(HTTP_CLIENTS)):
                yield from assignment(keyword.arg, keyword.value, node.lineno)
