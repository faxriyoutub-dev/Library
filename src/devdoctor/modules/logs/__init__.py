from __future__ import annotations

import re
from collections import Counter
from hashlib import sha256
from pathlib import Path

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.utils.safety import open_regular

LEVEL = re.compile(r"\b(CRITICAL|ERROR|WARN(?:ING)?)\b", re.I)
EXCEPTION = re.compile(r"^\s*(?:[\w.]+\.)?([A-Za-z_]\w*(?:Error|Exception))\s*(?::|$)")
CATEGORY = (
    (
        "database",
        re.compile(r"database|psycopg|sqlalchemy|mysql|sqlite|pymongo|redis", re.I),
        "Check database availability, connection limits and credentials.",
    ),
    (
        "timeout",
        re.compile(r"timeout|timed out|deadline exceeded", re.I),
        "Check upstream load, service latency and client deadlines.",
    ),
    (
        "memory",
        re.compile(r"memoryerror|out.of.memory|oom.kill", re.I),
        "Inspect memory limits, allocations and workload size.",
    ),
    (
        "http",
        re.compile(r"\bHTTP(?:/\d(?:\.\d)?)?\b|\bHTTP(?:Status|Connection)Error\b", re.I),
        "Check upstream status, retry policy and request configuration.",
    ),
)


class LogDoctor(DoctorModule):
    name = "logs"

    def inspect(self, context: ScanContext) -> list[Finding]:
        explicit = context.options.get("paths")
        if explicit is not None and (
            not isinstance(explicit, list) or any(not isinstance(item, str) for item in explicit)
        ):
            raise ConfigurationError("Log paths must be project-relative.")
        paths = (
            [context.input(item) for item in explicit]
            if explicit is not None
            else [entry.path for entry in context.scanner.source(".log")]
        )
        if not paths:
            return [self.finding("LOG001", "No log files selected", status=Status.SKIPPED)]
        findings = []
        for path in dict.fromkeys(paths):
            context.remaining()
            findings.extend(self._analyze(path, context))
        return findings

    def _analyze(self, path: Path, context: ScanContext) -> list[Finding]:
        groups: Counter[tuple[str, str, str]] = Counter()
        first: dict[tuple[str, str, str], int] = {}
        total = 0
        ignored = 0
        tracing: int | None = None
        location = path.relative_to(context.root).as_posix()

        def add(line: int, level: str, body: str, exception: str = "") -> None:
            category = next((name for name, rx, _ in CATEGORY if rx.search(body)), "general")
            normalized = re.sub(r"\b[0-9a-f]{8,}\b|\d+|(?:\w+://\S+)", "#", body.lower())
            signature = exception or sha256(normalized.strip().encode()).hexdigest()
            key = (level, category, signature)
            if key not in groups and len(groups) >= 1000:
                key = (level, category, "overflow")
            groups[key] += 1
            first.setdefault(key, line)

        try:
            with open_regular(path) as stream:
                limit = min(context.config.max_input_bytes, 64 * 1024)
                while data := stream.readline(limit + 1):
                    context.remaining()
                    total += 1
                    if len(data) > limit:
                        ignored += 1
                        while data and not data.endswith(b"\n"):
                            context.remaining()
                            data = stream.readline(limit + 1)
                        continue
                    line = data.decode("utf-8", errors="replace")
                    if "Traceback (most recent call last):" in line:
                        if tracing is not None:
                            add(tracing, "ERROR", "", "incomplete-traceback")
                        tracing = total
                        continue
                    if tracing is not None:
                        terminal = EXCEPTION.match(line)
                        if terminal:
                            add(tracing, "ERROR", line, terminal[1])
                            tracing = None
                            continue
                    match = LEVEL.search(line)
                    if match:
                        add(total, match[1].upper().replace("WARNING", "WARN"), line[match.end() :])
                if tracing is not None:
                    add(tracing, "ERROR", "", "incomplete-traceback")
        except OSError:
            return [
                self.finding(
                    "LOG002", "Log file could not be read", file_path=location, status=Status.ERROR
                )
            ]
        findings = [
            self.finding(
                "LOG000",
                "Log statistics",
                file_path=location,
                status=Status.WARNING if groups else (Status.SKIPPED if ignored else Status.PASS),
                evidence=f"{total} lines, {sum(groups.values())} events, {len(groups)} groups, {ignored} oversized lines skipped.",
            )
        ]
        recommendations = {name: recommendation for name, _, recommendation in CATEGORY}
        for key, count in groups.most_common():
            level, category, signature = key
            findings.append(
                self.finding(
                    "LOG003",
                    f"{level} event group ({category})",
                    file_path=location,
                    line_number=first[key],
                    evidence=f"{count} occurrences."
                    + (" Additional groups were aggregated." if signature == "overflow" else ""),
                    confidence=0.85,
                    severity=Severity.MEDIUM if level in {"ERROR", "CRITICAL"} else Severity.LOW,
                    recommendation=recommendations.get(
                        category, "Review this event in your local log viewer."
                    ),
                )
            )
        return findings
