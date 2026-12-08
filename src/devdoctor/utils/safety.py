from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path
from typing import BinaryIO

from devdoctor.core.exceptions import ConfigurationError

PATTERNS = (
    (
        re.compile(
            r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>\"']+"), "[REDACTED URL]"),
    (
        re.compile(
            r"\b\d{5,}:[A-Za-z0-9_-]{20,}\b|\b(?:gh[pousr]_|sk-(?:proj-)?|AKIA)[A-Za-z0-9_-]{12,}\b|\beyJ[\w-]+\.[\w-]+\.[\w-]+\b"
        ),
        "[REDACTED]",
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9=+/_\-.]+"), r"\1 [REDACTED]"),
    (
        re.compile(
            r"""(?i)\b([\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|credential|access[_-]?key|cookie)[\w-]*)(['"]?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
        ),
        r"\1\2[REDACTED]",
    ),
)
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def redact(value: str) -> str:
    for pattern, replacement in PATTERNS:
        value = pattern.sub(replacement, value)
    return CONTROL.sub("", value)


def project_path(root: Path, value: str | Path) -> Path:
    relative = Path(value)
    if relative.is_absolute() or relative.drive or ".." in relative.parts:
        raise ConfigurationError("Use a project-relative path without parent traversal.")
    candidate = root
    for part in relative.parts:
        candidate /= part
        if candidate.is_symlink() or getattr(candidate, "is_junction", lambda: False)():
            raise ConfigurationError(
                "Project input paths cannot traverse symbolic links or junctions."
            )
    try:
        candidate.resolve().relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        raise ConfigurationError("Path is outside the project.") from None
    return candidate


def open_regular(path: Path) -> BinaryIO:
    if not path.is_file() or path.is_symlink():
        raise OSError("Expected a regular file.")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("Expected a regular file.")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def read_text(path: Path, limit: int) -> str:
    with open_regular(path) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ConfigurationError("File exceeds the configured input limit.")
    return raw.decode("utf-8-sig")


def checksum(path: Path, byte_limit: int | None = None) -> str:
    digest = hashlib.sha256()
    total = 0
    with open_regular(path) as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(block)
            if byte_limit is not None and total > byte_limit:
                raise ConfigurationError("File exceeds the configured hashing limit.")
            digest.update(block)
    return digest.hexdigest()
