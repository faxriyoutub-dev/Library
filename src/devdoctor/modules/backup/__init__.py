from __future__ import annotations

import gzip
import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import time
import uuid
import zipfile
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Protocol

from devdoctor.adapters.base import Connection
from devdoctor.core.config import Permissions, ScanConfig
from devdoctor.core.exceptions import ConfigurationError, OperationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Status
from devdoctor.core.scanner import ProjectScanner
from devdoctor.modules.database import configured_url, parse_connection
from devdoctor.modules.security import sensitive
from devdoctor.utils.process import executable
from devdoctor.utils.safety import checksum, open_regular, project_path, read_text

ID = re.compile(r"[0-9a-f]{32}")
BACKUP_DIR = ".devdoctor/backups"
KINDS = {
    "project": "project.zip",
    "sqlite": "database.gz",
    "postgresql": "database.gz",
    "mysql": "database.gz",
}
LIMIT = 4 * 1024**3
ENTRY_LIMIT = 100_000
WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


@dataclass(frozen=True)
class BackupRecord:
    id: str
    kind: str
    created_at: str
    sha256: str
    size: int


class ByteReader(Protocol):
    def read(self, size: int, /) -> bytes: ...


class ByteWriter(Protocol):
    def write(self, data: bytes, /) -> int: ...


def copy_bounded(
    source: ByteReader, destination: ByteWriter | None, limit: int, deadline: float
) -> None:
    total = 0
    while block := source.read(1024 * 1024):
        total += len(block)
        if total > limit or time.monotonic() > deadline:
            raise OperationError("Backup exceeded its size or time limit.")
        if destination is not None:
            destination.write(block)


def sqlite_copy(source: Path, destination: Path, deadline: float) -> None:
    def progress(status: int, remaining: int, total: int) -> None:
        if time.monotonic() >= deadline:
            raise OperationError("SQLite backup timed out.")

    if not source.is_file():
        raise OperationError("The SQLite source file is missing.")
    with (
        closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=1)) as original,
        closing(sqlite3.connect(destination)) as target,
    ):
        original.backup(target, pages=256, progress=progress)
        if target.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise OperationError("SQLite integrity validation failed.")


class BackupDoctor(DoctorModule):
    name = "backup"

    def _service(self) -> BackupStore:
        root = self.path.resolve()
        if not root.is_dir():
            raise ConfigurationError("Backup project path must exist.")
        config = self.config or ScanConfig.load(root)
        return BackupStore(root, config, self.permissions or Permissions())

    def create(self, kind: str = "project", *, source: str | None = None) -> BackupRecord:
        return self._service().create(kind, source)

    def history(self) -> list[BackupRecord]:
        return self._service().history()

    def verify(self, backup_id: str) -> BackupRecord:
        return self._service().verify(backup_id)

    def restore(
        self, backup_id: str, destination: str | None = None, *, confirm: bool = False
    ) -> None:
        self._service().restore(backup_id, destination, confirm)

    def prune(
        self, keep: int, *, confirm: bool = False, expected: list[str] | None = None
    ) -> list[str]:
        return self._service().prune(keep, confirm, expected)

    def inspect(self, context: ScanContext) -> list[Finding]:
        store = BackupStore(context.root, context.config, context.permissions)
        history = store.history()
        if not history:
            return [self.finding("BAK001", "No managed backups found", status=Status.SKIPPED)]
        most_recent = history[0]
        try:
            store.verify(most_recent.id)
        except (OSError, OperationError, ValueError, RuntimeError, zipfile.BadZipFile):
            return [
                self.finding(
                    "BAK002",
                    "Latest backup failed integrity validation",
                    status=Status.FAIL,
                    recommendation="Create and validate a new backup before relying on it.",
                )
            ]
        return [
            self.finding(
                "BAK000",
                "Latest backup checksum and archive integrity verified",
                status=Status.PASS,
                evidence=f"{len(history)} managed backups. Latest kind: {most_recent.kind}.",
            )
        ]


class BackupStore:
    def __init__(self, root: Path, config: ScanConfig, permissions: Permissions) -> None:
        self.root = root
        self.config = config
        self.permissions = permissions
        self.folder = project_path(root, BACKUP_DIR)

    def _record(self, backup_id: str) -> tuple[Path, BackupRecord]:
        if not isinstance(backup_id, str) or not ID.fullmatch(backup_id):
            raise OperationError("Invalid backup identifier.")
        archive_dir = project_path(self.root, f"{BACKUP_DIR}/{backup_id}")
        manifest = project_path(self.root, f"{BACKUP_DIR}/{backup_id}/manifest.json")
        try:
            data = BackupRecord(**json.loads(read_text(manifest, 16_384)))
            created = datetime.fromisoformat(data.created_at)
            if (
                data.id != backup_id
                or data.kind not in KINDS
                or not re.fullmatch("[0-9a-f]{64}", data.sha256)
                or type(data.size) is not int
                or not 0 < data.size <= LIMIT
                or created.tzinfo is None
            ):
                raise ValueError
        except (TypeError, ValueError, OSError) as exc:
            raise OperationError("Backup manifest is missing or invalid.") from exc
        return archive_dir, data

    def history(self) -> list[BackupRecord]:
        if not self.folder.exists():
            return []
        records = []
        for index, item in enumerate(self.folder.iterdir()):
            if index >= ENTRY_LIMIT:
                raise OperationError("Backup history entry limit exceeded.")
            if ID.fullmatch(item.name):
                records.append(self._record(item.name)[1])
        return sorted(
            records,
            key=lambda record: (datetime.fromisoformat(record.created_at), record.id),
            reverse=True,
        )

    def create(self, kind: str, source: str | None) -> BackupRecord:
        if kind not in KINDS:
            raise OperationError("Unknown backup type.")
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        deadline = time.monotonic() + self.config.timeout
        identity = uuid.uuid4().hex
        with tempfile.TemporaryDirectory(dir=self.folder, prefix="stage-") as temporary:
            staging = Path(temporary) / identity
            staging.mkdir(mode=0o700)
            archive = staging / KINDS[kind]
            if kind == "project":
                self._project(archive, deadline)
            else:
                raw = Path(temporary) / "content"
                if kind == "sqlite":
                    if not source:
                        raise OperationError("SQLite requires a project-relative source file.")
                    database = project_path(self.root, source)
                    if database.stat().st_size > LIMIT:
                        raise OperationError("SQLite source exceeds the backup limit.")
                    sqlite_copy(database, raw, deadline)
                else:
                    self._native(kind, raw, restore=False, deadline=deadline)
                with raw.open("rb") as input_file, gzip.open(archive, "xb") as output:
                    copy_bounded(input_file, output, LIMIT, deadline)
            self._unpack(archive, kind, None)
            record = BackupRecord(
                identity,
                kind,
                datetime.now(timezone.utc).isoformat(),
                checksum(archive, LIMIT),
                archive.stat().st_size,
            )
            (staging / "manifest.json").write_text(json.dumps(asdict(record)), encoding="utf-8")
            staging.rename(self.folder / identity)
        return record

    def _project(self, archive: Path, deadline: float) -> None:
        scanner = ProjectScanner(self.root, self.config)
        items = scanner.files
        if scanner.truncated or scanner.read_errors:
            raise OperationError("Project inventory is incomplete. Increase limits or fix access.")
        total = 0
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as zipped:
            for item in items:
                if item.symlink or sensitive(item.relative):
                    continue
                path = project_path(self.root, item.relative)
                if total + item.size > LIMIT:
                    raise OperationError("Project backup exceeded its aggregate size limit.")
                with (
                    open_regular(path) as source,
                    zipped.open(item.relative, "w", force_zip64=True) as output,
                ):
                    copy_bounded(source, output, item.size, deadline)
                total += item.size

    def _archive(self, backup_id: str, record: BackupRecord) -> Path:
        return project_path(self.root, f"{BACKUP_DIR}/{backup_id}/{KINDS[record.kind]}")

    def verify(self, backup_id: str) -> BackupRecord:
        _, record = self._record(backup_id)
        archive = self._archive(backup_id, record)
        if archive.stat().st_size != record.size or checksum(archive, LIMIT) != record.sha256:
            raise OperationError("Backup checksum does not match its manifest.")
        self._unpack(archive, record.kind, None)
        return record

    def _unpack(self, archive: Path, kind: str, destination: Path | None) -> None:
        deadline = time.monotonic() + self.config.timeout
        if kind != "project":
            with gzip.open(archive, "rb") as stream:
                if destination is None:
                    copy_bounded(stream, None, LIMIT, deadline)
                else:
                    with destination.open("xb") as output:
                        copy_bounded(stream, output, LIMIT, deadline)
            return
        seen = set()
        total = 0
        with zipfile.ZipFile(archive) as zipped:
            if len(zipped.infolist()) > ENTRY_LIMIT:
                raise OperationError("Backup archive has too many members.")
            for info in zipped.infolist():
                name = info.filename
                part = PurePosixPath(name)
                mode = stat.S_IFMT(info.external_attr >> 16)
                if (
                    part.is_absolute()
                    or not part.parts
                    or name != part.as_posix()
                    or any(
                        piece in {".", ".."}
                        or piece.rstrip(". ") != piece
                        or piece.split(".")[0].upper() in WINDOWS_RESERVED
                        or any(char in piece for char in '\\:*?"<>|')
                        for piece in part.parts
                    )
                    or name.casefold() in seen
                    or mode not in {0, stat.S_IFREG}
                    or info.is_dir()
                ):
                    raise OperationError(
                        "Unsafe future extraction path or file type in backup archive."
                    )
                seen.add(name.casefold())
                total += info.file_size
                if total > LIMIT:
                    raise OperationError("Backup archive exceeds its aggregate size limit.")
                with zipped.open(info) as stream:
                    if destination is None:
                        copy_bounded(stream, None, info.file_size, deadline)
                    else:
                        output_path = project_path(destination, name)
                        output_path.parent.mkdir(parents=True, exist_ok=True)
                        with output_path.open("xb") as output:
                            copy_bounded(stream, output, info.file_size, deadline)

    def restore(self, backup_id: str, destination: str | None, confirm: bool) -> None:
        if not confirm:
            raise OperationError("Backup restoration requires confirmation.")
        record = self.verify(backup_id)
        archive = self._archive(backup_id, record)
        if record.kind in {"postgresql", "mysql"}:
            if destination is not None:
                raise OperationError("Native restore uses the configured database target.")
            with tempfile.TemporaryDirectory(prefix="devdoctor-restore-") as work:
                raw = Path(work) / "content"
                self._unpack(archive, record.kind, raw)
                self._native(
                    record.kind, raw, restore=True, deadline=time.monotonic() + self.config.timeout
                )
            return
        if not destination:
            raise OperationError("Provide a new project-relative restore destination.")
        target = project_path(self.root, destination)
        if target.exists() or not target.parent.is_dir() or target.is_relative_to(self.folder):
            raise OperationError("Restore requires a new target path with an existing parent.")
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".devdoctor-restore-") as work:
            staging = Path(work) / "content"
            if record.kind == "project":
                staging.mkdir()
                self._unpack(archive, record.kind, staging)
                if target.exists():
                    raise OperationError("Restore destination already exists.")
                staging.rename(target)
            else:
                raw = Path(work) / "raw"
                self._unpack(archive, record.kind, raw)
                sqlite_copy(raw, staging, time.monotonic() + self.config.timeout)
                os.link(staging, target)

    def prune(self, keep: int, confirm: bool, expected: list[str] | None) -> list[str]:
        if type(keep) is not int or keep < 0:
            raise OperationError("Retention count must be a nonnegative integer.")
        records = self.history()[keep:]
        if expected is not None and [record.id for record in records] != expected:
            raise OperationError("Backup history changed. Generate a new retention plan.")
        if not confirm:
            return [record.id for record in records]
        removed = []
        for record in records:
            folder, _ = self._record(record.id)
            archive = self._archive(record.id, record)
            if not archive.is_file() or {item.name for item in folder.iterdir()} != {
                archive.name,
                "manifest.json",
            }:
                raise OperationError("Retention found unexpected backup directory contents.")
            tombstone = self.folder / f"prune-{uuid.uuid4().hex}"
            folder.rename(tombstone)
            (tombstone / archive.name).unlink()
            (tombstone / "manifest.json").unlink()
            tombstone.rmdir()
            removed.append(record.id)
        return removed

    def _native(self, kind: str, raw: Path, *, restore: bool, deadline: float) -> None:
        if not self.permissions.network or not self.permissions.local_tools:
            raise OperationError(
                "Native database backup or restore requires network and local tool permissions."
            )
        options = self.config.section("database")
        context = ScanContext(
            self.root,
            self.config,
            self.permissions,
            ProjectScanner(self.root, self.config),
            options,
        )
        raw_url = configured_url(context)
        if raw_url is None:
            raise OperationError("Configure the database target URL.")
        connection = parse_connection(raw_url, context)
        if connection.scheme not in ({"mysql", "mariadb"} if kind == "mysql" else {"postgresql"}):
            raise OperationError("Configured database engine does not match the backup.")
        args, runtime = self._native_args(kind, connection, restore)
        with (
            tempfile.TemporaryDirectory(prefix="devdoctor-native-") as cwd,
            raw.open("rb" if restore else "xb") as stream,
        ):
            result = subprocess.run(
                args,
                env=runtime,
                cwd=cwd,
                timeout=max(0.1, deadline - time.monotonic()),
                stdin=stream if restore else subprocess.DEVNULL,
                stdout=subprocess.DEVNULL if restore else stream,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if result.returncode:
            raise OperationError("Native database backup tool returned an error.")

    def _native_args(
        self, kind: str, target: Connection, restore: bool
    ) -> tuple[list[str], dict[str, str]]:
        runtime = dict(os.environ)
        if (
            not target.username
            or not target.port
            or not target.database
            or target.database.startswith("-")
        ):
            raise OperationError(
                "Native tools require explicit database host, user, port and database."
            )
        if kind == "postgresql":
            name = "pg_restore" if restore else "pg_dump"
            runtime.update(
                PGPASSWORD=target.password or "",
                PGSSLMODE="verify-full" if target.tls else "disable",
                PGCONNECT_TIMEOUT=str(max(2, int(self.config.timeout))),
            )
            args = [
                "--host",
                target.host,
                "--port",
                str(target.port),
                "--username",
                target.username,
                "--dbname",
                target.database,
                "--no-password",
            ]
            args += (
                ["--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges"]
                if restore
                else ["--format=custom"]
            )
        else:
            name = "mysql" if restore else "mysqldump"
            runtime["MYSQL_PWD"] = target.password or ""
            args = [
                "--no-defaults",
                "--protocol=TCP",
                f"--host={target.host}",
                f"--port={target.port}",
                f"--user={target.username}",
                f"--connect-timeout={max(1, int(self.config.timeout))}",
                "--ssl-mode=VERIFY_IDENTITY" if target.tls else "--ssl-mode=DISABLED",
            ]
            if restore:
                args += ["--binary-mode", "--local-infile=0"]
            else:
                args += ["--single-transaction", "--no-tablespaces", "--skip-lock-tables"]
            args += ["--", target.database]
        binary = executable(name, self.root)
        if binary is None:
            raise OperationError("The required native database tool is unavailable on PATH.")
        return [binary, *args], runtime
