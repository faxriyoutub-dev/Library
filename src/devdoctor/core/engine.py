from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from pathlib import Path

from devdoctor.core.config import Permissions, ScanConfig
from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, ScanResult, Status
from devdoctor.core.registry import PluginRegistry
from devdoctor.core.scanner import ProjectScanner
from devdoctor.integrations import detect
from devdoctor.utils.privacy import private_diagnostics

logger = logging.getLogger(__name__)


def _builtins() -> tuple[DoctorModule, ...]:
    from devdoctor.modules.api import APIDoctor
    from devdoctor.modules.backup import BackupDoctor
    from devdoctor.modules.database import DatabaseDoctor
    from devdoctor.modules.dependencies import DependencyDoctor
    from devdoctor.modules.environment import EnvironmentDoctor
    from devdoctor.modules.files import FileDoctor
    from devdoctor.modules.logs import LogDoctor
    from devdoctor.modules.query import QueryDoctor
    from devdoctor.modules.security import SecurityDoctor

    return (
        EnvironmentDoctor(),
        DatabaseDoctor(),
        SecurityDoctor(),
        DependencyDoctor(),
        LogDoctor(),
        APIDoctor(),
        BackupDoctor(),
        QueryDoctor(),
        FileDoctor(),
    )


class DevDoctor:
    def __init__(
        self,
        path: str | Path = ".",
        *,
        config: ScanConfig | None = None,
        permissions: Permissions | None = None,
        modules: Iterable[DoctorModule] | None = None,
    ) -> None:
        self.path = Path(path).resolve()
        if not self.path.is_dir():
            raise ConfigurationError("Project path must be an existing directory.")
        self.config = config if config is not None else ScanConfig.load(self.path)
        self.permissions = permissions or Permissions()
        self.registry = PluginRegistry(_builtins() if modules is None else modules)
        self.plugin_findings = self.registry.load_trusted(self.permissions.trusted_plugins)

    def scan(self, module: str = "all") -> ScanResult:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.scan_async(module))
        raise ConfigurationError("Use await scan_async() inside an event loop.")

    async def scan_async(self, module: str = "all") -> ScanResult:
        start = time.monotonic()
        modules = self.registry.select(module)
        scanner = ProjectScanner(self.path, self.config)
        context = ScanContext(self.path, self.config, self.permissions, scanner)
        await asyncio.to_thread(lambda: scanner.files)
        semaphore = asyncio.Semaphore(self.config.concurrency)

        async def execute(check: DoctorModule) -> list[Finding]:
            async with semaphore:
                try:
                    with private_diagnostics():
                        result = await asyncio.wait_for(
                            check.run(check.context(context)), self.config.timeout
                        )
                    if not isinstance(result, list) or any(
                        not isinstance(item, Finding) or item.module != check.name
                        for item in result
                    ):
                        raise TypeError("Invalid diagnostic findings.")
                    return result
                except TimeoutError:
                    return [check.finding("CORE001", "Diagnostic timed out", status=Status.ERROR)]
                except asyncio.TimeoutError:
                    return [check.finding("CORE001", "Diagnostic timed out", status=Status.ERROR)]
                except ConfigurationError:
                    return [
                        check.finding(
                            "CORE002",
                            "Invalid diagnostic configuration",
                            status=Status.ERROR,
                            recommendation="Check the module configuration and its input limits.",
                        )
                    ]
                except Exception:
                    logger.warning("A diagnostic module failed.")
                    return [check.finding("CORE003", "Diagnostic failed", status=Status.ERROR)]

        detection = asyncio.create_task(asyncio.to_thread(detect, scanner))
        results = await asyncio.gather(*(execute(check) for check in modules))
        frameworks = await detection
        findings = [*self.plugin_findings, *(item for result in results for item in result)]
        if scanner.truncated or scanner.read_errors:
            findings.append(
                Finding(
                    "CORE004",
                    "core",
                    "Project inventory is incomplete",
                    status=Status.WARNING,
                    evidence=f"Inventory limit reached: {scanner.truncated}. Read errors: {scanner.read_errors}.",
                    recommendation="Review project permissions, ignore patterns and scan limits.",
                )
            )
        return ScanResult(tuple(findings), frameworks, round((time.monotonic() - start) * 1000))


def run_module(module: DoctorModule) -> ScanResult:
    return DevDoctor(
        module.path, config=module.config, permissions=module.permissions, modules=(module,)
    ).scan(module.name)
