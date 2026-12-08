"""Entry-point discovery that does not import discovered plugins."""

from __future__ import annotations

from importlib import metadata

ENTRY_POINT_GROUP = "devdoctor.plugins"
PLUGIN_API_VERSION = "1.0"


def discover() -> tuple[metadata.EntryPoint, ...]:
    return tuple(
        sorted(metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda point: point.name)
    )
