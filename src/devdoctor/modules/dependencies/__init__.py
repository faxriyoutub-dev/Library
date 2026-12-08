from __future__ import annotations

import ast
import json
import platform
import re
import sys
import tempfile
from importlib import metadata
from pathlib import Path
from typing import Any

import httpx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from devdoctor.core.config import load_toml
from devdoctor.core.exceptions import ConfigurationError, OperationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.integrations import import_roots
from devdoctor.utils.process import capture
from devdoctor.utils.safety import read_text


class DependencyDoctor(DoctorModule):
    name = "dependencies"

    def inspect(self, context: ScanContext) -> list[Finding]:
        virtual = sys.prefix != sys.base_prefix or hasattr(sys, "real_prefix")
        findings = [
            self.finding(
                "DEP001",
                "Virtual environment is active"
                if virtual
                else "No active virtual environment detected",
                status=Status.PASS if virtual else Status.WARNING,
                recommendation="" if virtual else "Run diagnostics with the project interpreter.",
            )
        ]
        active: dict[str, list[tuple[Requirement, str, int | None]]] = {}
        for requirement, file, line in self._requirements(context, findings):
            if requirement.marker is None or requirement.marker.evaluate({"extra": ""}):
                active.setdefault(canonicalize_name(requirement.name), []).append(
                    (requirement, file, line)
                )
        imports = self._imports(context)
        package_map = metadata.packages_distributions() if active else {}
        for name, declarations in sorted(active.items()):
            context.remaining()
            req, file, line = declarations[0]
            if len(declarations) > 1:
                findings.append(
                    self.finding(
                        "DEP002",
                        f"Multiple active declarations for {name}",
                        file_path=file,
                        line_number=line,
                        recommendation="Review overlapping constraints and consolidate duplicate declarations.",
                    )
                )
            if any(item.url for item, _, _ in declarations):
                findings.append(
                    self.finding(
                        "DEP009",
                        f"Direct-reference origin for {name} was not checked",
                        status=Status.SKIPPED,
                        file_path=file,
                        line_number=line,
                    )
                )
            try:
                installed = metadata.distribution(req.name)
                version = Version(installed.version)
            except metadata.PackageNotFoundError:
                findings.append(
                    self.finding(
                        "DEP003",
                        f"{name} is not installed",
                        file_path=file,
                        line_number=line,
                        recommendation="Install approved dependencies in the target environment.",
                    )
                )
                continue
            except (TypeError, InvalidVersion):
                findings.append(
                    self.finding(
                        "DEP004",
                        f"Installed version for {name} could not be evaluated",
                        status=Status.SKIPPED,
                    )
                )
                continue
            if any(
                not item.specifier.contains(version, prereleases=True)
                for item, _, _ in declarations
            ):
                findings.append(
                    self.finding(
                        "DEP004",
                        f"Installed {name} conflicts with project constraints",
                        file_path=file,
                        line_number=line,
                        severity=Severity.MEDIUM,
                        recommendation="Resolve the version constraints before updating.",
                    )
                )
            supported = installed.metadata["Requires-Python"]
            if supported:
                self._python(supported, file, findings)
            roots = {
                root
                for root, packages in package_map.items()
                if any(canonicalize_name(package) == name for package in packages)
            }
            if roots and imports and roots.isdisjoint(imports):
                findings.append(
                    self.finding(
                        "DEP006",
                        f"{name} has no detected direct imports",
                        file_path=file,
                        line_number=line,
                        confidence=0.45,
                        recommendation="Review CLI, dynamic and transitive usage before removal.",
                    )
                )
        if not active:
            findings.append(
                self.finding(
                    "DEP007",
                    "No active dependency declarations were analyzed",
                    status=Status.SKIPPED,
                )
            )
        elif not any(item.rule_id in {"DEP003", "DEP004", "DEP005", "DEP008"} for item in findings):
            findings.append(
                self.finding(
                    "DEP000",
                    "Active installed versions satisfy checked constraints",
                    status=Status.PASS,
                )
            )
        findings.extend(self._outdated(context))
        findings.extend(self.audit(context, context.options))
        return findings

    def _requirements(
        self, context: ScanContext, findings: list[Finding]
    ) -> list[tuple[Requirement, str, int | None]]:
        declarations: list[tuple[Requirement, str, int | None]] = []
        visited: set[Path] = set()

        def add(expression: str, file: str, line: int | None = None) -> None:
            try:
                declarations.append((Requirement(expression), file, line))
            except (TypeError, InvalidRequirement):
                findings.append(
                    self.finding(
                        "DEP008",
                        "Unsupported dependency declaration",
                        file_path=file,
                        line_number=line,
                        status=Status.SKIPPED,
                        recommendation="Use a PEP 508 declaration.",
                    )
                )

        def read_manifest(path: Path) -> None:
            context.remaining()
            if path in visited:
                return
            rel = path.relative_to(context.root).as_posix()
            try:
                if len(visited) >= 100:
                    raise ConfigurationError("Too many dependency manifests.")
                visited.add(path)
                lines = read_text(path, context.config.max_input_bytes).splitlines()
            except (OSError, ValueError, ConfigurationError):
                findings.append(
                    self.finding(
                        "DEP008",
                        "Requirement file could not be read",
                        file_path=rel,
                        status=Status.SKIPPED,
                    )
                )
                return
            expression = ""
            start = 1
            for number, raw in enumerate(lines, 1):
                if not expression:
                    start = number
                expression += raw.strip().removesuffix("\\")
                if raw.rstrip().endswith("\\"):
                    expression += " "
                    continue
                expression = re.split(r"\s+#", expression, maxsplit=1)[0].strip()
                if expression and not expression.startswith("#"):
                    include = re.fullmatch(r"(?:-r\s*|--requirement[ =])(.+)", expression)
                    if include:
                        try:
                            relative = path.parent.relative_to(context.root) / include[1].strip(
                                "'\""
                            )
                            read_manifest(context.input(relative))
                        except (ConfigurationError, ValueError):
                            findings.append(
                                self.finding(
                                    "DEP008",
                                    "Invalid requirement include",
                                    file_path=rel,
                                    line_number=start,
                                    status=Status.SKIPPED,
                                )
                            )
                    else:
                        add(re.split(r"\s+--hash=", expression, maxsplit=1)[0], rel, start)
                expression = ""
            if expression:
                findings.append(
                    self.finding(
                        "DEP008",
                        "Incomplete requirement continuation",
                        file_path=rel,
                        line_number=start,
                        status=Status.SKIPPED,
                    )
                )

        manifest = context.input("requirements.txt")
        if manifest.is_file():
            read_manifest(manifest)
        project = context.input("pyproject.toml")
        if project.is_file():
            try:
                table = load_toml(read_text(project, context.config.max_input_bytes)).get(
                    "project", {}
                )
                dependencies = table.get("dependencies", [])
                if not isinstance(dependencies, list):
                    raise TypeError
                for expression in dependencies:
                    add(expression, "pyproject.toml")
                if "requires-python" in table:
                    self._python(table["requires-python"], "pyproject.toml", findings)
                if table.get("optional-dependencies") or "dependencies" in table.get("dynamic", []):
                    findings.append(
                        self.finding(
                            "DEP010",
                            "Optional or dynamic dependencies were not evaluated",
                            file_path="pyproject.toml",
                            status=Status.SKIPPED,
                        )
                    )
            except (OSError, ValueError, AttributeError, TypeError, ConfigurationError):
                findings.append(
                    self.finding(
                        "DEP008",
                        "pyproject.toml could not be analyzed",
                        file_path="pyproject.toml",
                        status=Status.ERROR,
                    )
                )
        return declarations

    def _python(self, expression: str, file: str, findings: list[Finding]) -> None:
        try:
            supported = SpecifierSet(expression).contains(
                platform.python_version(), prereleases=True
            )
        except (InvalidSpecifier, TypeError):
            findings.append(
                self.finding(
                    "DEP005",
                    "Invalid Python compatibility constraint",
                    file_path=file,
                    status=Status.ERROR,
                )
            )
        else:
            if not supported:
                findings.append(
                    self.finding(
                        "DEP005",
                        "Current Python conflicts with declared compatibility",
                        file_path=file,
                        severity=Severity.MEDIUM,
                        recommendation="Use a supported Python interpreter.",
                    )
                )

    @staticmethod
    def _imports(context: ScanContext) -> set[str]:
        imports = set()
        for entry in context.scanner.source(".py")[:1000]:
            context.remaining()
            try:
                imports.update(
                    import_roots(ast.parse(read_text(entry.path, context.config.max_input_bytes)))
                )
            except (OSError, ValueError, SyntaxError, RecursionError, ConfigurationError):
                continue
        return imports

    @staticmethod
    def _public_packages(options: dict[str, Any], key: str) -> list[str]:
        names = options.get(key, [])
        if (
            not isinstance(names, list)
            or any(
                not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,98}[A-Za-z0-9])?", name)
                for name in names
            )
            or len(names) > 100
        ):
            raise ConfigurationError("Provide up to 100 public distribution names.")
        return sorted({canonicalize_name(name) for name in names})

    def _outdated(self, context: ScanContext) -> list[Finding]:
        names = self._public_packages(context.options, "outdated_packages")
        if not context.permissions.network or not names:
            return [
                self.finding(
                    "DEP011",
                    "Version comparison needs network permission and public package names",
                    status=Status.SKIPPED,
                )
            ]
        findings = []
        with httpx.Client(verify=True, trust_env=False, follow_redirects=False) as client:
            for name in names:
                try:
                    current = Version(metadata.version(name))
                    with client.stream(
                        "GET", f"https://pypi.org/pypi/{name}/json", timeout=context.remaining()
                    ) as response:
                        response.raise_for_status()
                        body = bytearray()
                        for block in response.iter_bytes():
                            context.remaining()
                            body.extend(block)
                            if len(body) > context.config.max_input_bytes:
                                raise ValueError
                    latest = Version(json.loads(body)["info"]["version"])
                except (
                    httpx.HTTPError,
                    metadata.PackageNotFoundError,
                    ValueError,
                    KeyError,
                    TimeoutError,
                ):
                    findings.append(
                        self.finding(
                            "DEP011",
                            f"Version comparison unavailable for {name}",
                            status=Status.SKIPPED,
                        )
                    )
                    continue
                findings.append(
                    self.finding(
                        "DEP011",
                        f"Newer public release exists for {name}"
                        if latest > current
                        else f"{name} is current",
                        status=Status.WARNING if latest > current else Status.PASS,
                        evidence=f"Installed {current}. PyPI reports {latest}.",
                        recommendation="Review compatibility and release notes before upgrading."
                        if latest > current
                        else "",
                    )
                )
        return findings

    @classmethod
    def audit(cls, context: ScanContext, options: dict[str, Any]) -> list[Finding]:
        doctor = cls()
        names = cls._public_packages(options, "audit_packages")
        if not (context.permissions.network and context.permissions.local_tools and names):
            return [
                doctor.finding(
                    "DEP012",
                    "Vulnerability audit requires permissions and public package names",
                    status=Status.SKIPPED,
                )
            ]

        def run() -> list[Finding]:
            findings: list[Finding] = []
            pins = []
            for name in names:
                try:
                    pins.append(f"{name}=={Version(metadata.version(name)).public}")
                except (metadata.PackageNotFoundError, InvalidVersion):
                    findings.append(
                        doctor.finding(
                            "DEP012", f"No installed version for {name}", status=Status.SKIPPED
                        )
                    )
            if not pins:
                return findings
            try:
                with tempfile.TemporaryDirectory(prefix="devdoctor-audit-") as folder:
                    manifest = Path(folder) / "requirements.txt"
                    manifest.write_text("\n".join(pins) + "\n", encoding="utf-8")
                    output = capture(
                        [
                            sys.executable,
                            "-I",
                            "-m",
                            "pip_audit",
                            "--disable-pip",
                            "--no-deps",
                            "--progress-spinner",
                            "off",
                            "--cache-dir",
                            folder,
                            "--format",
                            "json",
                            "-r",
                            str(manifest),
                        ],
                        context.remaining(),
                        context.config.max_input_bytes,
                        allowed=(0, 1),
                    )
                audited: set[str] = set()
                for dependency in json.loads(output)["dependencies"]:
                    name = canonicalize_name(dependency["name"])
                    if name not in names:
                        continue
                    audited.add(name)
                    if dependency.get("skip_reason"):
                        findings.append(
                            doctor.finding(
                                "DEP012", f"No advisory data for {name}", status=Status.SKIPPED
                            )
                        )
                    for item in dependency["vulns"]:
                        advisory = item["id"]
                        if not re.fullmatch(r"[A-Za-z0-9-]{3,64}", advisory):
                            advisory = "advisory"
                        findings.append(
                            doctor.finding(
                                "DEP013",
                                f"{name} has a published vulnerability ({advisory})",
                                severity=Severity.HIGH,
                                recommendation="Review the advisory and test a supported fixed version.",
                            )
                        )
                missing = {pin.split("==", 1)[0] for pin in pins} - audited
                for name in sorted(missing):
                    findings.append(
                        doctor.finding(
                            "DEP012", f"No audit response for {name}", status=Status.SKIPPED
                        )
                    )
            except (ValueError, KeyError, TypeError, OSError, OperationError, TimeoutError):
                return [
                    *findings,
                    doctor.finding(
                        "DEP012", "Dependency audit did not complete", status=Status.SKIPPED
                    ),
                ]
            return findings or [
                doctor.finding(
                    "DEP012",
                    "No advisories reported for checked public packages",
                    status=Status.PASS,
                )
            ]

        return context.scanner.audit_once(run)
