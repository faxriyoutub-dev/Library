from __future__ import annotations

import importlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from devdoctor.core.exceptions import DevDoctorError


class DriverUnavailable(DevDoctorError):
    """The optional database driver is unavailable."""


@dataclass(frozen=True)
class Connection:
    scheme: str
    host: str = ""
    port: int | None = None
    database: str = ""
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    path: Path | None = None
    tls: bool = True


def driver(name: str) -> ModuleType:
    try:
        return importlib.import_module(name)
    except ImportError:
        raise DriverUnavailable("Install the optional database driver.") from None


class DatabaseAdapter(ABC):
    @abstractmethod
    def probe(self, connection: Connection, timeout: float) -> str: ...
