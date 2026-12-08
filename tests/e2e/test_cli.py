import json
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from devdoctor.cli import app

runner = CliRunner()


def invoke(*args, path=None, user_input=None):
    return runner.invoke(
        app, [*args, *([] if path is None else ["--path", str(path)])], input=user_input
    )


def test_cli_main_help_version_and_doctor():
    assert invoke("--help").exit_code == 0
    assert invoke("--version").stdout.strip() == "0.1.0"
    proc = subprocess.run(
        [sys.executable, "-m", "devdoctor", "--version"], check=True, capture_output=True, text=True
    )
    assert proc.stdout.strip() == "0.1.0"
    assert "SQLite" in invoke("doctor").stdout
    assert invoke("plugins", "list").exit_code == 0


@pytest.mark.parametrize(
    "module",
    [
        "all",
        "env",
        "database",
        "security",
        "dependencies",
        "logs",
        "api",
        "backup",
        "query",
        "files",
    ],
)
def test_check_entry_points(tmp_path, module):
    result = invoke("check", module, path=tmp_path)
    assert result.exit_code == 0, result.stdout
    assert "diagnostics" in result.stdout


def test_scan_init_config_and_formats(project):
    root = project(**{".env": "TOKEN=never-show-this-secret"})
    assert invoke("init", path=root).exit_code == 0
    assert invoke("init", path=root).exit_code == 2
    assert invoke("scan", path=root).exit_code == 0
    assert invoke("scan", "--strict", path=root).exit_code == 1
    assert invoke("check", "unknown", path=root).exit_code == 2
    assert json.loads(invoke("config", path=root).stdout)["concurrency"] == 4
    for fmt, start in [
        ("json", "{"),
        ("sarif", "{"),
        ("html", "<!doctype html>"),
        ("markdown", "# DevDoctor"),
    ]:
        result = invoke("report", "--format", fmt, path=root)
        assert result.exit_code == 0, result.stdout
        assert result.stdout.startswith(start) and "never-show-this-secret" not in result.stdout
    assert invoke("report", path=root).exit_code == 0


def test_fix_preview_confirmation_and_idempotence(project):
    root = project(**{".env": "TOKEN=private-test", ".gitignore": "# existing\n"})
    file = root / ".gitignore"
    assert "+/.env" in invoke("fix", "--dry-run", path=root).stdout
    assert file.read_text() == "# existing\n"
    assert invoke("fix", "--apply", path=root, user_input="n\n").exit_code != 0
    assert file.read_text() == "# existing\n"
    assert invoke("fix", "--apply", path=root, user_input="y\n").exit_code == 0
    assert file.read_text().splitlines() == ["# existing", "/.env"]
    assert "No eligible" in invoke("fix", path=root).stdout


def test_backup_cli_roundtrip(project):
    root = project(**{"data.txt": "payload"})
    created = invoke("backup", "create", path=root)
    assert created.exit_code == 0, created.stdout
    value = json.loads(created.stdout)["id"]
    assert json.loads(invoke("backup", "history", path=root).stdout)[0]["id"] == value
    assert invoke("backup", "verify", value, path=root).exit_code == 0
    assert (
        invoke(
            "backup", "restore", value, "--destination", "recovered", path=root, user_input="y\n"
        ).exit_code
        == 0
    )
    assert (root / "recovered/data.txt").read_text() == "payload"
    assert invoke("backup", "prune", "0", "--apply", path=root, user_input="y\n").exit_code == 0
    assert json.loads(invoke("backup", "history", path=root).stdout) == []
