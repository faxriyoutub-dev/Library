from __future__ import annotations

import json
import re
import sys

from pathspec import GitIgnoreSpec

from devdoctor.core.exceptions import ConfigurationError, OperationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.rules.security import PRIVATE, TOKEN, source_matches
from devdoctor.utils.process import capture, executable
from devdoctor.utils.safety import read_text

SENSITIVE = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.prod",
    ".env.staging",
    ".env.development",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
)
GIT_IGNORE = GitIgnoreSpec.from_lines(SENSITIVE)
COMPOSE_NAMES = {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
EXAMPLE_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}


def sensitive(path: str) -> bool:
    basename = path.rsplit("/", 1)[-1]
    return basename not in EXAMPLE_NAMES and (
        basename.startswith(".env.") or GIT_IGNORE.match_file(path)
    )


class SecurityDoctor(DoctorModule):
    name = "security"

    def inspect(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        sources = context.scanner.source(".py")
        for entry in sources:
            context.remaining()
            try:
                content = read_text(entry.path, context.config.max_input_bytes)
            except (ValueError, OSError, ConfigurationError):
                findings.append(
                    self.finding(
                        "SEC012",
                        "Source could not be analyzed",
                        file_path=entry.relative,
                        status=Status.SKIPPED,
                    )
                )
                continue
            for match in source_matches(content):
                findings.append(
                    self.finding(
                        match.code,
                        match.title,
                        file_path=entry.relative,
                        line_number=match.line,
                        severity=match.severity,
                        confidence=match.confidence,
                        recommendation=match.recommendation,
                        status=Status.SKIPPED if match.code == "SEC012" else Status.WARNING,
                    )
                )
        findings.extend(self._git(context))
        findings.extend(self._config(context))
        if sources and not any(
            item.rule_id.startswith("SEC0") and item.rule_id != "SEC012" for item in findings
        ):
            if not any(item.rule_id == "SEC012" for item in findings):
                findings.insert(
                    0,
                    self.finding(
                        "SEC000",
                        "Python source checks completed without matches",
                        status=Status.PASS,
                    ),
                )
        elif not sources:
            findings.insert(
                0,
                self.finding("SEC012", "No Python source files discovered", status=Status.SKIPPED),
            )
        findings.extend(self._bandit(context))
        from devdoctor.modules.dependencies import DependencyDoctor

        findings.extend(
            self.finding(
                "SEC018",
                item.title,
                description=item.description,
                status=item.status,
                severity=item.severity,
                confidence=item.confidence,
                recommendation=item.recommendation,
                evidence=item.evidence,
            )
            for item in DependencyDoctor.audit(context, context.config.section("dependencies"))
        )
        return findings

    def _config(self, context: ScanContext) -> list[Finding]:
        findings = []
        entries = tuple(
            item
            for item in context.scanner.files
            if not item.symlink
            and (
                item.path.name.lower() == "dockerfile"
                or item.path.suffix in {".yml", ".yaml", ".toml", ".json", ".ini"}
            )
        )
        for entry in entries:
            context.remaining()
            try:
                text = read_text(entry.path, context.config.max_input_bytes)
            except (ValueError, OSError, ConfigurationError):
                continue
            name = entry.path.name.lower()
            for number, line in enumerate(text.splitlines(), 1):
                if TOKEN.search(line) or PRIVATE.search(line):
                    findings.append(
                        self.finding(
                            "SEC017",
                            "Potential credential in project configuration",
                            file_path=entry.relative,
                            line_number=number,
                            severity=Severity.HIGH,
                            recommendation="Rotate the credential and inject it through the runtime secret store.",
                        )
                    )
                if name == "dockerfile" and re.match(
                    r"^\s*USER\s+(?:root|0)(?:\s|:|$)", line, re.I
                ):
                    findings.append(
                        self.finding(
                            "SEC019",
                            "Dockerfile explicitly selects the root user",
                            file_path=entry.relative,
                            line_number=number,
                            severity=Severity.MEDIUM,
                            confidence=0.75,
                            recommendation="Make the final runtime stage use an unprivileged service user.",
                        )
                    )
                if name in COMPOSE_NAMES and re.match(
                    r"^\s*privileged:\s*(?:true|yes|on)\s*(?:#.*)?$", line, re.I
                ):
                    findings.append(
                        self.finding(
                            "SEC020",
                            "Compose service requests privileged access",
                            file_path=entry.relative,
                            line_number=number,
                            severity=Severity.HIGH,
                            recommendation="Remove privileged mode and grant only required capabilities.",
                        )
                    )
        return findings

    def _git(self, context: ScanContext) -> list[Finding]:
        findings = []
        tracked: set[str] = set()
        if (context.root / ".git").is_dir() and not (context.root / ".git").is_symlink():
            git = executable("git", context.root)
            try:
                if git is None:
                    raise OperationError("Git is unavailable.")
                output = capture(
                    [
                        git,
                        "-c",
                        "core.fsmonitor=false",
                        "-C",
                        str(context.root),
                        "ls-files",
                        "-z",
                        "--cached",
                    ],
                    context.remaining(),
                    context.config.max_input_bytes,
                )
                tracked = {
                    name
                    for name in output.decode("utf-8", errors="replace").split("\0")
                    if sensitive(name)
                }
            except (OSError, OperationError, TimeoutError):
                findings.append(
                    self.finding("SEC016", "Git index could not be checked", status=Status.SKIPPED)
                )
        else:
            findings.append(
                self.finding("SEC016", "No project Git index found", status=Status.SKIPPED)
            )
        for name in sorted(tracked):
            findings.append(
                self.finding(
                    "SEC013",
                    "Sensitive file is tracked by Git",
                    file_path=name,
                    severity=Severity.HIGH,
                    recommendation="Rotate exposed secrets and remove the file from the index and history.",
                )
            )
        for item in context.scanner.files:
            if item.relative not in tracked and sensitive(item.relative):
                findings.append(
                    self.finding(
                        "SEC014",
                        "Sensitive file is visible to the project scan",
                        file_path=item.relative,
                        severity=Severity.MEDIUM,
                        fix_available=not item.symlink
                        and item.path.parent == context.root
                        and item.path.name in {".env", ".env.local", ".env.production"},
                        recommendation="Exclude the file from Git and verify that it has never been committed.",
                    )
                )
        return findings

    def _bandit(self, context: ScanContext) -> list[Finding]:
        if not context.permissions.local_tools:
            return [
                self.finding(
                    "SEC015", "Bandit requires local tool permission", status=Status.SKIPPED
                )
            ]
        sources = context.scanner.source(".py")
        if not sources:
            return [self.finding("SEC015", "No Python sources for Bandit", status=Status.SKIPPED)]
        findings = []
        try:
            for offset in range(0, len(sources), 32):
                batch = sources[offset : offset + 32]
                allowed = {str(item.path): item.relative for item in batch}
                output = capture(
                    [
                        sys.executable,
                        "-I",
                        "-m",
                        "bandit",
                        "--ignore-nosec",
                        "-q",
                        "-f",
                        "json",
                        "--",
                        *allowed,
                    ],
                    context.remaining(),
                    context.config.max_input_bytes,
                    allowed=(0, 1),
                )
                payload = json.loads(output)
                for result in payload["results"]:
                    code = result["test_id"]
                    relative = allowed.get(result["filename"])
                    if not relative or not isinstance(code, str):
                        continue
                    severity = Severity.__members__.get(result["issue_severity"], Severity.MEDIUM)
                    confidence = {"LOW": 0.35, "MEDIUM": 0.65, "HIGH": 0.95}.get(
                        result["issue_confidence"], 0.5
                    )
                    findings.append(
                        self.finding(
                            "BANDIT-" + code,
                            "Bandit flagged a Python security rule",
                            file_path=relative,
                            line_number=result["line_number"],
                            severity=severity,
                            confidence=confidence,
                            recommendation="Review the Bandit rule and replace the unsafe pattern.",
                        )
                    )
                if payload.get("errors"):
                    findings.append(
                        self.finding("SEC015", "Bandit skipped some inputs", status=Status.SKIPPED)
                    )
        except (ValueError, KeyError, TypeError, OSError, OperationError, TimeoutError):
            findings.append(
                self.finding(
                    "SEC015",
                    "Bandit check was unavailable",
                    status=Status.SKIPPED,
                    recommendation="Install the audit extra and review tool limits.",
                )
            )
        return findings or [
            self.finding("SEC015", "Bandit completed without findings", status=Status.PASS)
        ]
