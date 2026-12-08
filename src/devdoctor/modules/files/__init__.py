from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.core.scanner import FileEntry
from devdoctor.utils.safety import checksum

TEMP = {".tmp", ".bak", ".swp", ".orig", ".pyc", ".pyo", ".cache"}
ASSETS = {".css", ".js", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".html"}


class FileDoctor(DoctorModule):
    name = "files"

    def inspect(self, context: ScanContext) -> list[Finding]:
        threshold = context.options.get("large_bytes", 10 * 1024 * 1024)
        hash_limit = context.options.get("hash_bytes", 64 * 1024 * 1024)
        checksums = context.options.get("checksums", [])
        if any(
            type(value) is not int or value <= 0 for value in (threshold, hash_limit)
        ) or not isinstance(checksums, list):
            raise ConfigurationError("Invalid file scanner options.")
        entries = context.scanner.files
        findings = []
        sizes: dict[int, list[FileEntry]] = defaultdict(list)
        cached: dict[str, str] = {}

        def task_hash(entry: FileEntry) -> str:
            if entry.relative not in cached:
                cached[entry.relative] = checksum(entry.path, hash_limit)
            return cached[entry.relative]

        for entry in entries:
            context.remaining()
            if entry.symlink:
                if entry.broken:
                    findings.append(
                        self.finding(
                            "FILE001",
                            "Broken symbolic link",
                            file_path=entry.relative,
                            recommendation="Correct the target or remove the unused link after review.",
                        )
                    )
                continue
            if entry.size == 0:
                findings.append(
                    self.finding(
                        "FILE002",
                        "Empty file",
                        file_path=entry.relative,
                        confidence=0.75,
                        recommendation="Check whether the file is an intentional marker.",
                    )
                )
            else:
                sizes[entry.size].append(entry)
            if entry.size >= threshold:
                findings.append(
                    self.finding(
                        "FILE003",
                        "Large project file",
                        file_path=entry.relative,
                        evidence=f"{entry.size} bytes.",
                        recommendation="Review whether this belongs in artifact storage.",
                    )
                )
            if entry.path.suffix in TEMP or entry.path.name.endswith("~"):
                findings.append(
                    self.finding(
                        "FILE004",
                        "Temporary or cache artifact",
                        file_path=entry.relative,
                        recommendation="Verify it is disposable and exclude it from version control.",
                    )
                )
            if entry.path.suffix in ASSETS and PurePosixPath(entry.relative).parts[0] in {
                "old",
                "archive",
                "unused",
            }:
                findings.append(
                    self.finding(
                        "FILE007",
                        "Archived asset may be unused",
                        file_path=entry.relative,
                        confidence=0.3,
                        recommendation="Verify static, dynamic and deployment references before removing it.",
                    )
                )
        for size, candidates in sizes.items():
            if len(candidates) < 2:
                continue
            hashes: dict[str, list[FileEntry]] = defaultdict(list)
            for entry in candidates:
                context.remaining()
                try:
                    hashes[task_hash(entry)].append(entry)
                except (OSError, ConfigurationError):
                    findings.append(
                        self.finding(
                            "FILE005",
                            "Duplicate checksum comparison unavailable",
                            file_path=entry.relative,
                            status=Status.SKIPPED,
                        )
                    )
            for matches in hashes.values():
                if len(matches) > 1:
                    for item in matches:
                        findings.append(
                            self.finding(
                                "FILE005",
                                "Duplicate file content",
                                file_path=item.relative,
                                evidence=f"{len(matches)} files share {size} bytes of identical content.",
                                recommendation="Review usages before consolidating copies.",
                            )
                        )
        for value in checksums:
            path = context.input(value)
            try:
                digest = checksum(path, hash_limit)
            except (OSError, ConfigurationError):
                findings.append(
                    self.finding(
                        "FILE006", "Requested checksum is unavailable", status=Status.SKIPPED
                    )
                )
            else:
                findings.append(
                    self.finding(
                        "FILE006",
                        "SHA-256 file checksum",
                        status=Status.PASS,
                        file_path=path.relative_to(context.root).as_posix(),
                        evidence=digest,
                    )
                )
        return [
            self.finding(
                "FILE000",
                "Project directory statistics",
                status=Status.PASS
                if not context.scanner.truncated and not context.scanner.read_errors
                else Status.SKIPPED,
                severity=Severity.INFO,
                evidence=f"{len(entries)} entries, {sum(item.size for item in entries)} bytes.",
            ),
            *findings,
        ]
