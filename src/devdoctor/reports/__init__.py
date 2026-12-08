from __future__ import annotations

import html
import json
from urllib.parse import quote

from rich.console import Console
from rich.table import Table
from rich.text import Text

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.models import ScanResult, Severity, Status

FORMATS = ("terminal", "json", "html", "markdown", "sarif")
STATUS_STYLE = {
    Status.PASS: "green",
    Status.FAIL: "red",
    Status.WARNING: "yellow",
    Status.SKIPPED: "dim",
    Status.ERROR: "bold red",
}


def terminal(result: ScanResult, console: Console) -> None:
    table = Table(title="DevDoctor diagnostics")
    for field in ("Module", "Status", "Severity", "Finding", "Location", "Recommendation"):
        table.add_column(field)
    for item in result.findings:
        location = item.file_path or ""
        if item.line_number:
            location += f":{item.line_number}"
        title = item.title + ("\n" + item.evidence if item.evidence else "")
        table.add_row(
            Text(item.module),
            Text(item.status.value, style=STATUS_STYLE[item.status]),
            Text(item.severity.value),
            Text(title),
            Text(location),
            Text(item.recommendation),
        )
    console.print(table)
    console.print(Text(" | ".join(f"{key} {value}" for key, value in result.summary().items())))
    if result.frameworks:
        console.print(Text("Detected: " + ", ".join(result.frameworks)))


def _markdown(value: object) -> str:
    rendered = html.escape(str(value if value is not None else ""), quote=False).replace("\n", " ")
    for token in ("\\", "|", chr(96), "*", "_", "[", "]", "~"):
        rendered = rendered.replace(token, "\\" + token)
    return rendered


def render(result: ScanResult, format_name: str) -> str:
    columns = (
        "module",
        "rule_id",
        "status",
        "severity",
        "confidence",
        "title",
        "description",
        "file_path",
        "line_number",
        "evidence",
        "recommendation",
        "fix_available",
        "id",
    )
    data = result.to_dict()
    if format_name == "json":
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if format_name == "sarif":
        return json.dumps(_sarif(result), indent=2, ensure_ascii=False) + "\n"
    rows = (
        [item[key].value if key in {"severity", "status"} else item[key] for key in columns]
        for item in data["findings"]
    )
    headings = [key.replace("_", " ").title() for key in columns]
    summary = " | ".join(f"{key} {value}" for key, value in result.summary().items())
    if format_name == "markdown":
        return (
            "\n".join(
                [
                    "# DevDoctor report",
                    "",
                    summary,
                    "",
                    "| " + " | ".join(headings) + " |",
                    "| " + " | ".join("---" for _ in headings) + " |",
                    *("| " + " | ".join(_markdown(value) for value in row) + " |" for row in rows),
                ]
            )
            + "\n"
        )
    if format_name == "html":
        header = "".join(f'<th scope="col">{key}</th>' for key in headings)
        contents = "".join(
            "<tr>"
            + "".join(
                f"<td>{html.escape(str(value if value is not None else ''))}</td>" for value in row
            )
            + "</tr>"
            for row in rows
        )
        return (
            '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            "<title>DevDoctor report</title><style>body{font:16px system-ui;margin:2rem;color:#1b2935}"
            "table{border-collapse:collapse}td,th{border:1px solid #c9d2dc;padding:.6em;vertical-align:top}"
            "th{background:#e9f0f6;text-align:left}tbody tr:nth-child(even){background:#f5f7fa}</style>"
            f"<h1>DevDoctor report</h1><p>{summary}</p><table><thead><tr>{header}</tr></thead><tbody>{contents}</tbody></table></html>\n"
        )
    raise ConfigurationError("Choose JSON, HTML, Markdown or SARIF for serialized output.")


def _sarif(result: ScanResult) -> dict[str, object]:
    from devdoctor import __version__

    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for item in result.findings:
        if item.status in {Status.PASS, Status.SKIPPED}:
            continue
        rule = f"{item.module}/{item.rule_id}"
        rules.setdefault(rule, {"id": rule, "shortDescription": {"text": item.title}})
        level = (
            "error"
            if item.status in {Status.ERROR, Status.FAIL}
            or item.severity in {Severity.CRITICAL, Severity.HIGH}
            else ("warning" if item.severity == Severity.MEDIUM else "note")
        )
        entry: dict[str, object] = {
            "ruleId": rule,
            "level": level,
            "message": {
                "text": item.description
                + (" " + item.recommendation if item.recommendation else "")
            },
            "partialFingerprints": {"devdoctorFindingId": item.id},
            "properties": {
                "confidence": item.confidence,
                "severity": item.severity.value,
                "status": item.status.value,
            },
        }
        if item.file_path:
            location: dict[str, object] = {"artifactLocation": {"uri": quote(item.file_path)}}
            if item.line_number:
                location["region"] = {"startLine": item.line_number}
            entry["locations"] = [{"physicalLocation": location}]
        results.append(entry)
    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DevDoctor",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {"summary": result.summary()},
            }
        ],
    }
