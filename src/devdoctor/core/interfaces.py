from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from devdoctor.core.config import Permissions, ScanConfig
from devdoctor.core.models import Finding, ScanResult, Severity, Status
from devdoctor.core.scanner import ProjectScanner
from devdoctor.utils.safety import project_path


@dataclass(frozen=True)
class ScanContext:
    root: Path
    config: ScanConfig
    permissions: Permissions
    scanner: ProjectScanner
    options: dict[str, Any] = field(default_factory=dict)
    deadline: float = float("inf")

    def input(self, value: str | Path) -> Path:
        return project_path(self.root, value)

    def remaining(self) -> float:
        remaining = min(self.config.timeout, self.deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError("Diagnostic deadline exceeded.")
        return remaining


class DiagnosticRule(Protocol):
    rule_id: str

    def evaluate(self, context: ScanContext) -> list[Finding]: ...


class DoctorModule(ABC):
    name: str
    api_version = "1.0"

    def __init__(
        self,
        path: str | Path = ".",
        *,
        config: ScanConfig | None = None,
        permissions: Permissions | None = None,
    ) -> None:
        self.path = Path(path)
        self.config = config
        self.permissions = permissions

    def check(self) -> ScanResult:
        from devdoctor.core.engine import run_module

        return run_module(self)

    async def check_async(self) -> ScanResult:
        from devdoctor.core.engine import DevDoctor

        doctor = DevDoctor(
            self.path, config=self.config, permissions=self.permissions, modules=(self,)
        )
        return await doctor.scan_async(self.name)

    async def run(self, context: ScanContext) -> list[Finding]:
        return await asyncio.to_thread(self.inspect, context)

    @abstractmethod
    def inspect(self, context: ScanContext) -> list[Finding]: ...

    def finding(
        self,
        rule_id: str,
        title: str,
        *,
        description: str = "",
        severity: Severity = Severity.INFO,
        confidence: float = 1.0,
        status: Status = Status.WARNING,
        file_path: str | None = None,
        line_number: int | None = None,
        evidence: str | None = None,
        recommendation: str = "",
        fix_available: bool = False,
    ) -> Finding:
        return Finding(
            rule_id,
            self.name,
            title,
            description or title,
            severity,
            confidence,
            status,
            file_path,
            line_number,
            evidence,
            recommendation,
            fix_available,
        )

    def context(self, context: ScanContext) -> ScanContext:
        return replace(
            context,
            options=context.config.section(self.name),
            deadline=time.monotonic() + context.config.timeout,
        )


class RuleDoctor(DoctorModule):
    def __init__(
        self, name: str, rules: tuple[DiagnosticRule, ...], path: str | Path = "."
    ) -> None:
        super().__init__(path)
        self.name = name
        self.rules = rules

    def inspect(self, context: ScanContext) -> list[Finding]:
        findings = []
        for rule in self.rules:
            context.remaining()
            findings.extend(rule.evaluate(context))
        return findings
