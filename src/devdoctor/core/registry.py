from __future__ import annotations

import re
from collections.abc import Iterable

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule
from devdoctor.core.models import Finding, Status
from devdoctor.plugins import PLUGIN_API_VERSION, discover

NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


class PluginRegistry:
    def __init__(self, modules: Iterable[DoctorModule] = ()) -> None:
        self._modules: dict[str, DoctorModule] = {}
        for module in modules:
            self.register(module)

    def register(self, module: DoctorModule) -> None:
        if not isinstance(module, DoctorModule) or not NAME.fullmatch(getattr(module, "name", "")):
            raise ConfigurationError(
                "A module must implement DoctorModule and declare a valid name."
            )
        if module.api_version != PLUGIN_API_VERSION:
            raise ConfigurationError("The plugin API version is incompatible.")
        if module.name in self._modules or module.name in {"all", "core", "plugins"}:
            raise ConfigurationError("A module name is reserved or already registered.")
        self._modules[module.name] = module

    def load_trusted(self, names: tuple[str, ...]) -> list[Finding]:
        if not names:
            return []
        points = discover()
        findings = []
        for name in dict.fromkeys(names):
            matches = [point for point in points if point.name == name]
            try:
                if len(matches) != 1 or name in self._modules or not NAME.fullmatch(name):
                    raise ConfigurationError(
                        "Trusted entry-point name is missing, ambiguous or invalid."
                    )
                factory = matches[0].load()
                module = factory()
                if not isinstance(module, DoctorModule) or module.name != name:
                    raise ConfigurationError("The plugin name and entry-point name must match.")
                self.register(module)
            except Exception:
                findings.append(
                    Finding(
                        "PLUGIN001",
                        "plugins",
                        "Trusted plugin could not be loaded",
                        status=Status.ERROR,
                        recommendation="Verify the installed plugin and its API version.",
                        evidence=name if NAME.fullmatch(name) else None,
                    )
                )
        return findings

    def select(self, name: str) -> tuple[DoctorModule, ...]:
        if name == "all":
            return tuple(self._modules.values())
        if name not in self._modules:
            raise ConfigurationError("Unknown diagnostic module.")
        return (self._modules[name],)
