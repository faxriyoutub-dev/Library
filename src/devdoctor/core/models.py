from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from enum import Enum
from hashlib import sha256
from pathlib import PurePosixPath
from typing import Any

from devdoctor.utils.safety import redact


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    module: str
    title: str
    description: str = ""
    severity: Severity = Severity.INFO
    confidence: float = 1.0
    status: Status = Status.WARNING
    file_path: str | None = None
    line_number: int | None = None
    evidence: str | None = None
    recommendation: str = ""
    fix_available: bool = False
    id: str = field(init=False)

    def __post_init__(self) -> None:
        if not 0 <= self.confidence <= 1:
            raise ValueError("Confidence must be between 0 and 1.")
        if self.line_number is not None and self.line_number < 1:
            raise ValueError("Line numbers start at one.")
        if self.file_path is not None:
            path = PurePosixPath(self.file_path.replace(chr(92), "/"))
            if (
                path.is_absolute()
                or ".." in path.parts
                or (len(path.as_posix()) >= 2 and path.as_posix()[1] == ":")
            ):
                raise ValueError("Finding paths must be project-relative.")
            object.__setattr__(self, "file_path", path.as_posix())
        for name in (
            "rule_id",
            "module",
            "title",
            "description",
            "file_path",
            "evidence",
            "recommendation",
        ):
            value = getattr(self, name)
            if isinstance(value, str):
                object.__setattr__(self, name, redact(value))
        identity = repr((self.module, self.rule_id, self.file_path, self.line_number, self.title))
        object.__setattr__(self, "id", sha256(identity.encode()).hexdigest()[:24])

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    frameworks: tuple[str, ...] = ()
    duration_ms: int = 0
    schema_version: str = "1.0"

    def summary(self) -> dict[str, int]:
        counts = Counter(item.status.value for item in self.findings)
        return {status.value: counts[status.value] for status in Status}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "frameworks": list(self.frameworks),
            "duration_ms": self.duration_ms,
            "summary": self.summary(),
            "findings": [item.to_dict() for item in self.findings],
        }
