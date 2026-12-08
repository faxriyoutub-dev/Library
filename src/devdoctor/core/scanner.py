from __future__ import annotations

import os
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from threading import Lock

from pathspec import GitIgnoreSpec

from devdoctor.core.config import DEFAULT_IGNORES, ScanConfig
from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.models import Finding
from devdoctor.utils.safety import read_text


@dataclass(frozen=True)
class FileEntry:
    path: Path
    relative: str
    size: int
    symlink: bool = False
    broken: bool = False


class ProjectScanner:
    def __init__(self, root: Path, config: ScanConfig) -> None:
        self.root = root
        self.config = config
        self.truncated = False
        self.read_errors = 0
        self._audit_lock = Lock()
        self._audit: list[Finding] | None = None

    def audit_once(self, run: Callable[[], list[Finding]]) -> list[Finding]:
        with self._audit_lock:
            if self._audit is None:
                self._audit = run()
            return self._audit

    @cached_property
    def files(self) -> tuple[FileEntry, ...]:
        entries: list[FileEntry] = []
        root_patterns = GitIgnoreSpec.from_lines(self.config.exclude)
        stack: list[tuple[Path, tuple[tuple[str, GitIgnoreSpec], ...]]] = [(self.root, ())]
        visited = 0
        deadline = time.monotonic() + self.config.timeout
        while stack:
            folder, inherited = stack.pop()
            specs = inherited
            ignore = folder / ".gitignore"
            try:
                if ignore.is_file() and not ignore.is_symlink():
                    rules = GitIgnoreSpec.from_lines(
                        read_text(ignore, self.config.max_input_bytes).splitlines()
                    )
                    prefix = folder.relative_to(self.root).as_posix()
                    specs = (*specs, ("" if prefix == "." else prefix + "/", rules))
            except (OSError, UnicodeError, ValueError, ConfigurationError):
                self.read_errors += 1
            try:
                with os.scandir(folder) as children:
                    for item in children:
                        visited += 1
                        if visited > self.config.max_files or time.monotonic() > deadline:
                            self.truncated = True
                            return tuple(sorted(entries, key=lambda entry: entry.relative))
                        path = Path(item.path)
                        relative = path.relative_to(self.root).as_posix()
                        try:
                            link = (
                                item.is_symlink() or getattr(path, "is_junction", lambda: False)()
                            )
                            info = item.stat(follow_symlinks=False)
                            link = link or bool(
                                getattr(info, "st_file_attributes", 0)
                                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                            )
                            directory = item.is_dir(follow_symlinks=False) and not link
                            check_path = relative + "/" if directory else relative
                            ignored = root_patterns.match_file(check_path) or self._ignored(
                                check_path, specs
                            )
                            if item.name in DEFAULT_IGNORES or ignored:
                                continue
                            if directory:
                                stack.append((path, specs))
                            elif link or item.is_file(follow_symlinks=False):
                                entries.append(
                                    FileEntry(
                                        path,
                                        relative,
                                        info.st_size if not link else 0,
                                        link,
                                        link and not path.exists(),
                                    )
                                )
                        except OSError:
                            self.read_errors += 1
            except OSError:
                self.read_errors += 1
        return tuple(sorted(entries, key=lambda item: item.relative))

    @staticmethod
    def _ignored(relative: str, specs: tuple[tuple[str, GitIgnoreSpec], ...]) -> bool:
        ignored = False
        for prefix, spec in specs:
            decision = spec.check_file(relative[len(prefix) :]).include
            if decision is not None:
                ignored = decision
        return ignored

    def source(self, suffix: str) -> tuple[FileEntry, ...]:
        return tuple(item for item in self.files if not item.symlink and item.path.suffix == suffix)
