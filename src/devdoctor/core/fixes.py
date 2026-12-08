from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from devdoctor.core.exceptions import OperationError
from devdoctor.core.models import ScanResult
from devdoctor.utils.safety import open_regular, project_path

FIXABLE = {".env", ".env.local", ".env.production"}


@dataclass(frozen=True)
class IgnorePlan:
    before: bytes | None = field(repr=False)
    after: bytes = field(repr=False)
    lines: tuple[str, ...]

    def diff(self) -> str:
        count = len(self.before.splitlines()) if self.before else 0
        return (
            f"--- a/.gitignore\n+++ b/.gitignore\n@@ -{count},0 +{count + 1},{len(self.lines)} @@\n"
            + "".join(f"+{line}\n" for line in self.lines)
        )


def _current(path: Path) -> bytes | None:
    if not path.exists():
        return None
    with open_regular(path) as stream:
        current = stream.read(256 * 1024 + 1)
    if len(current) > 256 * 1024:
        raise OperationError(".gitignore exceeds the safe edit limit.")
    current.decode("utf-8-sig")
    return current


def plan_ignore(root: Path, result: ScanResult) -> IgnorePlan | None:
    paths = sorted(
        {
            item.file_path
            for item in result.findings
            if item.module == "security"
            and item.rule_id == "SEC014"
            and item.fix_available
            and item.file_path is not None
            and item.file_path in FIXABLE
        }
    )
    if not paths:
        return None
    original = _current(project_path(root, ".gitignore"))
    before = original or b""
    newline = b"\r\n" if b"\r\n" in before else b"\n"
    lines = tuple(f"/{name}" for name in paths)
    separator = newline if before and not before.endswith(b"\n") else b""
    return IgnorePlan(
        original, before + separator + b"".join(line.encode() + newline for line in lines), lines
    )


def apply_ignore(root: Path, plan: IgnorePlan, *, confirm: bool = False) -> None:
    if not confirm:
        raise OperationError("Applying a fix requires confirmation.")
    target = project_path(root, ".gitignore")
    lock = project_path(root, ".devdoctor")
    lock.mkdir(mode=0o700, exist_ok=True)
    lock_path = project_path(root, ".devdoctor/fix.lock")
    try:
        handle = lock_path.open("xb")
    except FileExistsError:
        raise OperationError("Another fix is holding the project lock.") from None
    temp = None
    try:
        if _current(target) != plan.before:
            raise OperationError(".gitignore changed since planning. Generate a new diff.")
        with tempfile.NamedTemporaryFile(
            dir=root, prefix=".devdoctor-fix-", delete=False
        ) as stream:
            temp = Path(stream.name)
            stream.write(plan.after)
            stream.flush()
            os.fsync(stream.fileno())
        if plan.before is not None:
            temp.chmod(stat.S_IMODE(target.stat().st_mode))
        os.replace(temp, target)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
        handle.close()
        lock_path.unlink(missing_ok=True)
