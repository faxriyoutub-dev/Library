"""DevDoctor's stable public entry points."""

import logging

from devdoctor.core.config import Permissions, ScanConfig
from devdoctor.core.engine import DevDoctor
from devdoctor.core.interfaces import DiagnosticRule, DoctorModule, RuleDoctor, ScanContext
from devdoctor.core.models import Finding, ScanResult, Severity, Status
from devdoctor.modules.api import APIDoctor
from devdoctor.modules.backup import BackupDoctor, BackupRecord
from devdoctor.modules.database import DatabaseDoctor
from devdoctor.modules.dependencies import DependencyDoctor
from devdoctor.modules.environment import EnvironmentDoctor
from devdoctor.modules.files import FileDoctor
from devdoctor.modules.logs import LogDoctor
from devdoctor.modules.query import QueryDoctor
from devdoctor.modules.security import SecurityDoctor

__version__ = "0.1.0"

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "APIDoctor",
    "BackupDoctor",
    "BackupRecord",
    "DatabaseDoctor",
    "DependencyDoctor",
    "DevDoctor",
    "DiagnosticRule",
    "DoctorModule",
    "EnvironmentDoctor",
    "FileDoctor",
    "Finding",
    "LogDoctor",
    "Permissions",
    "QueryDoctor",
    "RuleDoctor",
    "ScanConfig",
    "ScanContext",
    "ScanResult",
    "SecurityDoctor",
    "Severity",
    "Status",
    "__version__",
]
