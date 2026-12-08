from __future__ import annotations

import json
import platform
import sqlite3
import sys
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from enum import Enum
from importlib.resources import files
from pathlib import Path
from subprocess import TimeoutExpired
from typing import Annotated, TypeVar

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from devdoctor import BackupDoctor, DevDoctor, Permissions, ScanConfig, ScanResult, __version__
from devdoctor.core.exceptions import DevDoctorError
from devdoctor.core.fixes import apply_ignore, plan_ignore
from devdoctor.plugins import discover
from devdoctor.reports import render, terminal
from devdoctor.utils.safety import project_path

app = typer.Typer(
    help="Diagnose backend projects.", no_args_is_help=True, pretty_exceptions_enable=False
)
plugins = typer.Typer(help="Inspect installed plugin entry points.", no_args_is_help=True)
backup = typer.Typer(help="Create, verify and restore managed backups.", no_args_is_help=True)
app.add_typer(plugins, name="plugins")
app.add_typer(backup, name="backup")

PathOption = Annotated[Path, typer.Option("--path", "-p", help="Project root.")]
NetworkOption = Annotated[
    bool, typer.Option("--allow-network", help="Allow configured network checks.")
]
ToolOption = Annotated[bool, typer.Option("--allow-tools", help="Allow optional local tools.")]
UnsafeOption = Annotated[
    bool,
    typer.Option(
        "--allow-unsafe-http", help="Allow configured HTTP methods other than GET and HEAD."
    ),
]
TrustOption = Annotated[
    list[str] | None,
    typer.Option("--trust-plugin", help="Load an explicitly trusted installed entry point."),
]
OriginOption = Annotated[
    list[str] | None,
    typer.Option(
        "--credential-origin",
        help="Allow configured bearer authentication for this exact HTTPS origin.",
    ),
]
T = TypeVar("T")


class ReportFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    html = "html"
    markdown = "markdown"
    sarif = "sarif"


@contextmanager
def operation() -> Iterator[None]:
    try:
        yield
    except DevDoctorError as exc:
        Console(stderr=True).print(Text(f"Error: {exc}", style="bold red"))
        raise typer.Exit(2) from None
    except (OSError, UnicodeError, ValueError, sqlite3.Error, zipfile.BadZipFile, TimeoutExpired):
        Console(stderr=True).print(
            Text(
                "Error: operation could not finish. Check the input, permissions and limits.",
                style="bold red",
            )
        )
        raise typer.Exit(2) from None


def perform(label: str, task: Callable[[], T]) -> T:
    console = Console(stderr=True)
    with (
        operation(),
        Progress(
            SpinnerColumn(),
            TextColumn("{task.description}"),
            console=console,
            disable=not console.is_terminal,
            transient=True,
        ) as progress,
    ):
        progress.add_task(label, total=None)
        return task()


def _permissions(
    network: bool,
    tools: bool,
    unsafe_http: bool = False,
    trust: list[str] | None = None,
    origins: list[str] | None = None,
) -> Permissions:
    return Permissions(
        network=network,
        local_tools=tools,
        unsafe_http=unsafe_http,
        trusted_plugins=tuple(trust or ()),
        credential_origins=tuple(origins or ()),
    )


def _scan(path: Path, scope: str, permission: Permissions) -> ScanResult:
    return perform(
        "Running diagnostics", lambda: DevDoctor(path, permissions=permission).scan(scope)
    )


def _output(result: ScanResult, output_format: ReportFormat, strict: bool) -> None:
    if output_format == ReportFormat.terminal:
        terminal(result, Console())
    else:
        typer.echo(render(result, output_format.value), nl=False)
    totals = result.summary()
    if strict and (totals["FAIL"] or totals["ERROR"] or totals["WARNING"]):
        raise typer.Exit(1)


def _version(requested: bool) -> None:
    if requested:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    """Run local checks and export structured findings."""


@app.command()
def init(path: PathOption = Path(".")) -> None:
    """Write a starter configuration into the project."""
    with operation():
        target = project_path(path.resolve(), "devdoctor.toml")
        if not target.parent.is_dir():
            raise DevDoctorError("The project directory must exist.")
        config_text = (
            files("devdoctor.templates").joinpath("devdoctor.toml").read_text(encoding="utf-8")
        )
        try:
            with target.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(config_text)
        except FileExistsError:
            raise DevDoctorError("devdoctor.toml already exists.") from None
    Console().print(Text("Created devdoctor.toml", style="green"))


@app.command()
def scan(
    path: PathOption = Path("."),
    allow_network: NetworkOption = False,
    allow_tools: ToolOption = False,
    allow_unsafe_http: UnsafeOption = False,
    trust_plugin: TrustOption = None,
    credential_origin: OriginOption = None,
    strict: bool = False,
) -> None:
    """Run all available diagnostic modules."""
    result = _scan(
        path,
        "all",
        _permissions(
            allow_network, allow_tools, allow_unsafe_http, trust_plugin, credential_origin
        ),
    )
    _output(result, ReportFormat.terminal, strict)


@app.command()
def check(
    module: Annotated[
        str,
        typer.Argument(
            help="all, env, database, security, dependencies, logs, api, backup, query, files, or a trusted plugin"
        ),
    ],
    path: PathOption = Path("."),
    allow_network: NetworkOption = False,
    allow_tools: ToolOption = False,
    allow_unsafe_http: UnsafeOption = False,
    trust_plugin: TrustOption = None,
    credential_origin: OriginOption = None,
    strict: bool = False,
) -> None:
    """Run a named diagnostic module."""
    result = _scan(
        path,
        module,
        _permissions(
            allow_network, allow_tools, allow_unsafe_http, trust_plugin, credential_origin
        ),
    )
    _output(result, ReportFormat.terminal, strict)


@app.command()
def report(
    path: PathOption = Path("."),
    format_name: Annotated[ReportFormat, typer.Option("--format")] = ReportFormat.terminal,
    module: Annotated[str, typer.Option("--module")] = "all",
    allow_network: NetworkOption = False,
    allow_tools: ToolOption = False,
    allow_unsafe_http: UnsafeOption = False,
    trust_plugin: TrustOption = None,
    credential_origin: OriginOption = None,
    strict: bool = False,
) -> None:
    """Run a scan and write its report to standard output."""
    result = _scan(
        path,
        module,
        _permissions(
            allow_network, allow_tools, allow_unsafe_http, trust_plugin, credential_origin
        ),
    )
    _output(result, format_name, strict)


@app.command()
def fix(
    path: PathOption = Path("."),
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    apply: Annotated[bool, typer.Option("--apply")] = False,
) -> None:
    """Preview eligible .gitignore additions and optionally confirm them."""
    with operation():
        if dry_run and apply:
            raise DevDoctorError("Choose one fix mode.")
        root = path.resolve()
        plan = plan_ignore(root, _scan(root, "security", Permissions()))
        if plan is None:
            typer.echo("No eligible fixes found.")
            return
        typer.echo(plan.diff(), nl=False)
        if apply:
            typer.confirm("Apply these exact .gitignore additions?", abort=True)
            apply_ignore(root, plan, confirm=True)
            typer.echo("Applied .gitignore additions.")


@plugins.command("list")
def list_plugins() -> None:
    """List plugin entry points without loading them."""
    table = Table("Name", "State")
    for item in discover():
        from devdoctor.utils.safety import redact

        table.add_row(Text(redact(item.name)), "Requires explicit trust")
    if table.row_count:
        Console().print(table)
    else:
        typer.echo("No installed plugin entry points.")


@app.command("config")
def show_config(path: PathOption = Path(".")) -> None:
    """Show effective scan limits and recognized module sections."""
    with operation():
        config = ScanConfig.load(path.resolve())
        typer.echo(
            json.dumps(
                {
                    "concurrency": config.concurrency,
                    "timeout": config.timeout,
                    "max_input_bytes": config.max_input_bytes,
                    "max_files": config.max_files,
                    "exclude_rule_count": len(config.exclude),
                    "sections": [
                        name
                        for name in (
                            "env",
                            "database",
                            "security",
                            "dependencies",
                            "logs",
                            "api",
                            "backup",
                            "query",
                            "files",
                        )
                        if name in config.options
                    ],
                },
                indent=2,
            )
        )


@app.command()
def doctor() -> None:
    """Show local runtime and optional driver availability."""
    from importlib import metadata

    typer.echo(
        f"DevDoctor {__version__} | Python {platform.python_version()} | {platform.system()} | SQLite {sqlite3.sqlite_version}"
    )
    typer.echo(
        "Virtual environment: " + ("active" if sys.prefix != sys.base_prefix else "inactive")
    )
    for name in ("psycopg", "PyMySQL", "pymongo", "redis", "bandit", "pip-audit"):
        try:
            metadata.version(name)
        except metadata.PackageNotFoundError:
            typer.echo(f"{name}: optional, missing")
        else:
            typer.echo(f"{name}: installed")


@backup.command("create")
def backup_create(
    kind: str = "project",
    source: str | None = None,
    path: PathOption = Path("."),
    allow_network: NetworkOption = False,
    allow_tools: ToolOption = False,
) -> None:
    """Create a project, SQLite, PostgreSQL or MySQL backup."""
    service = BackupDoctor(path, permissions=_permissions(allow_network, allow_tools))
    record = perform("Creating backup", lambda: service.create(kind, source=source))
    typer.echo(json.dumps(asdict(record)))


@backup.command("history")
def backup_history(path: PathOption = Path(".")) -> None:
    """List managed backup manifests."""
    with operation():
        typer.echo(json.dumps([asdict(item) for item in BackupDoctor(path).history()], indent=2))


@backup.command("verify")
def backup_verify(backup_id: str, path: PathOption = Path(".")) -> None:
    """Verify a backup checksum and archive integrity."""
    perform("Verifying backup", lambda: BackupDoctor(path).verify(backup_id))
    typer.echo("Backup integrity verified.")


@backup.command("restore")
def backup_restore(
    backup_id: str,
    destination: str | None = None,
    path: PathOption = Path("."),
    allow_network: NetworkOption = False,
    allow_tools: ToolOption = False,
) -> None:
    """Restore to a new local path or the configured native database."""
    typer.confirm("Restore this verified backup to the selected destination?", abort=True)
    service = BackupDoctor(path, permissions=_permissions(allow_network, allow_tools))
    perform("Restoring backup", lambda: service.restore(backup_id, destination, confirm=True))
    typer.echo("Restore completed.")


@backup.command("prune")
def backup_prune(keep: int, path: PathOption = Path("."), apply: bool = False) -> None:
    """Preview retention and optionally confirm deletion."""
    with operation():
        service = BackupDoctor(path)
        plan = service.prune(keep)
        typer.echo(json.dumps(plan, indent=2))
        if apply and plan:
            typer.confirm("Delete these managed backups?", abort=True)
            service.prune(keep, confirm=True, expected=plan)
            typer.echo("Retention applied.")
