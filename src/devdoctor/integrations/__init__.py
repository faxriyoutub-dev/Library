"""Framework identification through static configuration and import declarations."""

from __future__ import annotations

import ast
import re

from devdoctor.core.config import load_toml
from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.scanner import ProjectScanner
from devdoctor.utils.safety import project_path, read_text

IMPORTS = {
    "django": "Django",
    "rest_framework": "Django REST Framework",
    "fastapi": "FastAPI",
    "flask": "Flask",
    "sqlalchemy": "SQLAlchemy",
    "celery": "Celery",
    "redis": "Redis",
    "aiogram": "Aiogram",
}
PACKAGES = {"djangorestframework": "Django REST Framework", **IMPORTS}
DOCKER = {
    "dockerfile": "Docker",
    "compose.yaml": "Docker Compose",
    "compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "docker-compose.yml": "Docker Compose",
}


def detect(scanner: ProjectScanner) -> tuple[str, ...]:
    found = {
        DOCKER[entry.path.name.lower()]
        for entry in scanner.files
        if not entry.symlink and entry.path.name.lower() in DOCKER
    }
    for name in ("requirements.txt", "pyproject.toml"):
        try:
            content = read_text(project_path(scanner.root, name), scanner.config.max_input_bytes)
            if name == "pyproject.toml":
                project = load_toml(content).get("project", {})
                content = "\n".join(
                    item for item in project.get("dependencies", []) if isinstance(item, str)
                )
        except (OSError, ValueError, AttributeError, TypeError, ConfigurationError):
            continue
        for line in content.splitlines():
            match = re.match(r"^\s*([\w.-]+)", line)
            if match and match[1].lower() in PACKAGES:
                found.add(PACKAGES[match[1].lower()])
    for entry in scanner.source(".py")[:1_000]:
        try:
            content = read_text(entry.path, scanner.config.max_input_bytes)
            tree = ast.parse(content)
        except (OSError, ValueError, SyntaxError, RecursionError, ConfigurationError):
            continue
        found.update(IMPORTS[name] for name in import_roots(tree) if name in IMPORTS)
    return tuple(sorted(found))


def import_roots(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(item.name.split(".")[0] for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names
