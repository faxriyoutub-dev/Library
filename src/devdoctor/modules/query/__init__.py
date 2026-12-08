from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from sqlglot import exp, parse
from sqlglot.errors import SqlglotError

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.utils.safety import read_text


class QueryDoctor(DoctorModule):
    name = "query"

    def inspect(self, context: ScanContext) -> list[Finding]:
        queries = context.options.get("paths")
        if queries is not None and (
            not isinstance(queries, list) or any(not isinstance(item, str) for item in queries)
        ):
            raise ConfigurationError("Query paths must be a list.")
        paths = (
            [context.input(item) for item in queries]
            if queries is not None
            else [item.path for item in context.scanner.source(".sql")]
        )
        findings = []
        dialect = context.options.get("dialect")
        for path in paths:
            context.remaining()
            relative = path.relative_to(context.root).as_posix()
            try:
                text = read_text(path, context.config.max_input_bytes)
            except (OSError, ValueError, ConfigurationError):
                findings.append(
                    self.finding(
                        "SQL001",
                        "SQL file could not be read",
                        status=Status.SKIPPED,
                        file_path=relative,
                    )
                )
                continue
            findings.extend(self.analyze_sql(text, dialect=dialect, file_path=relative))
        plan = context.options.get("plan")
        if plan:
            path = context.input(plan)
            try:
                findings.extend(
                    self.analyze_plan(
                        json.loads(read_text(path, context.config.max_input_bytes)),
                        file_path=path.relative_to(context.root).as_posix(),
                    )
                )
            except (OSError, ValueError, ConfigurationError):
                findings.append(
                    self.finding("SQL008", "EXPLAIN JSON could not be read", status=Status.SKIPPED)
                )
        samples = context.options.get("samples")
        if samples:
            findings.extend(
                self.analyze_samples(
                    samples, dialect=dialect, slow_ms=context.options.get("slow_ms", 500)
                )
            )
        return findings or [
            self.finding(
                "SQL001", "No SQL or recorded query plan configured", status=Status.SKIPPED
            )
        ]

    def analyze_sql(
        self, sql: str, *, dialect: str | None = None, file_path: str | None = None
    ) -> list[Finding]:
        findings = []
        try:
            statements = parse(sql, read=dialect, error_message_context=0)
        except (ValueError, SqlglotError, RecursionError):
            return [
                self.finding(
                    "SQL001",
                    "SQL parser could not interpret this input",
                    status=Status.SKIPPED,
                    file_path=file_path,
                )
            ]
        if not any(statements):
            return [
                self.finding(
                    "SQL001", "No SQL statements found", status=Status.SKIPPED, file_path=file_path
                )
            ]
        for statement in statements:
            if statement is None:
                continue
            if isinstance(statement, exp.Command):
                findings.append(
                    self.finding(
                        "SQL001",
                        "SQL syntax was only partially parsed",
                        status=Status.SKIPPED,
                        file_path=file_path,
                    )
                )
            for selection in statement.find_all(exp.Select):
                if any(
                    isinstance(column, exp.Star)
                    or isinstance(column, exp.Column)
                    and column.is_star
                    for column in selection.expressions
                ):
                    findings.append(
                        self.finding(
                            "SQL002",
                            "SELECT projects every column",
                            file_path=file_path,
                            recommendation="Select only columns required by consumers.",
                        )
                    )
                for join in selection.args.get("joins", []):
                    if not any(join.args.get(key) for key in ("on", "using", "method")):
                        findings.append(
                            self.finding(
                                "SQL003",
                                "JOIN may multiply rows",
                                file_path=file_path,
                                confidence=0.7,
                                recommendation="Review cross joins and verify the join predicate.",
                            )
                        )
                where = selection.args.get("where")
                if where is not None and selection.find(exp.Table):
                    candidates = {
                        column.sql()
                        for predicate in where.find_all(
                            exp.EQ, exp.In, exp.GT, exp.GTE, exp.LT, exp.LTE
                        )
                        for column in predicate.iter_expressions()
                        if isinstance(column, exp.Column)
                    }
                    if candidates:
                        findings.append(
                            self.finding(
                                "SQL004",
                                "Review index coverage for filtered columns",
                                file_path=file_path,
                                confidence=0.55,
                                evidence=f"{len(candidates)} candidate predicate columns.",
                                recommendation="Compare existing indexes for equality and range predicates. Use a recorded plan to verify selectivity.",
                            )
                        )
                for join in selection.args.get("joins", []):
                    alias = join.this.alias_or_name
                    effective = selection.args.get("expressions", []) + [
                        value
                        for key, value in selection.args.items()
                        if key in {"where", "group", "having", "order"}
                        and isinstance(value, exp.Expression)
                    ]
                    if (
                        alias
                        and join.side == "LEFT"
                        and len(selection.args.get("joins", [])) == 1
                        and all(
                            not any(
                                column.table in {"", alias} for column in part.find_all(exp.Column)
                            )
                            for part in effective
                        )
                        and all(not part.find(exp.Star) for part in effective)
                    ):
                        findings.append(
                            self.finding(
                                "SQL009",
                                "LEFT JOIN output appears unused",
                                file_path=file_path,
                                confidence=0.55,
                                recommendation="Review whether the join is needed. Removing it may change row multiplicity.",
                            )
                        )
        return findings or [
            self.finding(
                "SQL000",
                "SQL parsed and static rules completed",
                status=Status.PASS,
                file_path=file_path,
            )
        ]

    def analyze_samples(
        self,
        samples: Iterable[dict[str, Any]],
        *,
        dialect: str | None = None,
        slow_ms: float = 500,
    ) -> list[Finding]:
        fingerprints: Counter[str] = Counter()
        findings = []
        invalid = 0
        for index, sample in enumerate(samples, 1):
            if index > 10_000:
                invalid += 1
                break
            if not isinstance(sample, dict) or not isinstance(sample.get("sql"), str):
                invalid += 1
                continue
            elapsed = sample.get("duration_ms")
            if (
                isinstance(elapsed, (int, float))
                and not isinstance(elapsed, bool)
                and elapsed >= slow_ms
            ):
                findings.append(
                    self.finding(
                        "SQL005",
                        "Slow query sample",
                        evidence=f"Sample {index}: {elapsed:.1f} ms.",
                        recommendation="Compare representative timings and inspect the query plan.",
                    )
                )
            try:
                statement = parse(sample["sql"], read=dialect, error_message_context=0)[0]
                if isinstance(statement, exp.Select):
                    fingerprint = statement.transform(
                        lambda node: exp.Placeholder() if isinstance(node, exp.Literal) else node
                    ).sql()
                    fingerprints[fingerprint] += 1
            except (SqlglotError, ValueError, IndexError, RecursionError):
                invalid += 1
        for number, count in enumerate((count for count in fingerprints.values() if count >= 3), 1):
            findings.append(
                self.finding(
                    "SQL006",
                    "Repeated SELECT pattern may indicate N+1 queries",
                    confidence=0.65,
                    evidence=f"Group {number}: {count} similar queries.",
                    recommendation="Review relationship traversal and consider eager loading or batching.",
                )
            )
        if invalid:
            findings.append(
                self.finding(
                    "SQL001",
                    "Some query samples were skipped",
                    status=Status.SKIPPED,
                    evidence=f"{invalid} samples.",
                )
            )
        return findings or [
            self.finding(
                "SQL011",
                "Query samples assessed",
                status=Status.PASS if fingerprints else Status.SKIPPED,
            )
        ]

    def analyze_django(self, queries: Iterable[dict[str, Any]]) -> list[Finding]:
        return self.analyze_samples(
            {"sql": sample.get("sql"), "duration_ms": _django_ms(sample.get("time"))}
            for sample in queries
        )

    def analyze_sqlalchemy(
        self, queries: Iterable[dict[str, Any]], *, dialect: str | None = None
    ) -> list[Finding]:
        return self.analyze_samples(queries, dialect=dialect)

    def analyze_plan(self, plan: Any, *, file_path: str | None = None) -> list[Finding]:
        pending = [plan]
        findings = []
        known = 0
        while pending:
            item = pending.pop()
            if isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, dict):
                kind = item.get("Node Type") or item.get("access_type")
                if isinstance(kind, str):
                    known += 1
                    if kind in {"Seq Scan", "Parallel Seq Scan", "ALL"}:
                        findings.append(
                            self.finding(
                                "SQL007",
                                "Plan contains a full table scan",
                                severity=Severity.LOW,
                                confidence=0.9,
                                file_path=file_path,
                                recommendation="Check table size, predicate selectivity and available indexes.",
                            )
                        )
                pending.extend(item.values())
        return findings or [
            self.finding(
                "SQL008",
                "Recorded plan reviewed" if known else "Recorded plan format unavailable",
                file_path=file_path,
                status=Status.PASS if known else Status.SKIPPED,
            )
        ]


def _django_ms(value: Any) -> float | None:
    try:
        return float(value) * 1000
    except (TypeError, ValueError):
        return None
