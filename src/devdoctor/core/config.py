from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.utils.safety import project_path, read_text

_toml = import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")

DEFAULT_IGNORES = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".devdoctor",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
)


@dataclass(frozen=True)
class Permissions:
    network: bool = False
    unsafe_http: bool = False
    trusted_plugins: tuple[str, ...] = ()
    local_tools: bool = False
    credential_origins: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanConfig:
    concurrency: int = 4
    timeout: float = 10
    max_input_bytes: int = 1024 * 1024
    max_files: int = 20_000
    exclude: tuple[str, ...] = ()
    options: MappingProxyType[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        limits = (
            (self.concurrency, 1, 32, int),
            (self.timeout, 0.1, 300, (int, float)),
            (self.max_input_bytes, 1024, 32 * 1024 * 1024, int),
            (self.max_files, 1, 100_000, int),
        )
        for value, low, high, kind in limits:
            if (
                isinstance(value, bool)
                or not isinstance(value, kind)
                or not math.isfinite(value)
                or not low <= value <= high
            ):
                raise ConfigurationError("Scan limits are outside their permitted range.")
        if not isinstance(self.exclude, (tuple, list)) or any(
            not isinstance(item, str) for item in self.exclude
        ):
            raise ConfigurationError("Exclude must be a list of Git-style patterns.")
        object.__setattr__(self, "exclude", tuple(self.exclude))

    def section(self, name: str) -> dict[str, Any]:
        section = self.options.get(name, {})
        if not isinstance(section, dict):
            raise ConfigurationError("Module options must be a TOML table.")
        return section

    @classmethod
    def load(cls, root: Path) -> ScanConfig:
        settings_path = project_path(root, "devdoctor.toml")
        if not settings_path.exists():
            return cls()
        try:
            settings = load_toml(read_text(settings_path, 256 * 1024))
            scan = settings.pop("scan", {})
            if not isinstance(scan, dict):
                raise ConfigurationError("Scan options must be a TOML table.")
            return cls(options=MappingProxyType(settings), **scan)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            raise ConfigurationError(
                "Cannot read devdoctor.toml. Check TOML syntax and option names."
            ) from exc


def load_toml(text: str) -> dict[str, Any]:
    return cast(dict[str, Any], _toml.loads(text))
