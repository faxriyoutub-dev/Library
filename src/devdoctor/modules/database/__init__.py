from __future__ import annotations

import io
import ipaddress
import os
import re
import socket
import ssl
import time
from urllib.parse import unquote, urlsplit

from dotenv.parser import parse_stream

from devdoctor.adapters import (
    MariaDBAdapter,
    MongoDBAdapter,
    MySQLAdapter,
    PostgreSQLAdapter,
    RedisAdapter,
    SQLiteAdapter,
)
from devdoctor.adapters.base import Connection, DatabaseAdapter, DriverUnavailable
from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.modules.environment import valid_database_url
from devdoctor.utils.safety import read_text

ADAPTERS: dict[str, tuple[DatabaseAdapter, int | None, str]] = {
    "postgresql": (PostgreSQLAdapter(), 5432, "postgres"),
    "mysql": (MySQLAdapter(), 3306, "mysql"),
    "mariadb": (MariaDBAdapter(), 3306, "mysql"),
    "sqlite": (SQLiteAdapter(), None, ""),
    "mongodb": (MongoDBAdapter(), 27017, "mongo"),
    "mongodb+srv": (MongoDBAdapter(), None, "mongo"),
    "redis": (RedisAdapter(), 6379, "redis"),
    "rediss": (RedisAdapter(), 6379, "redis"),
}
ALIASES = {
    "postgres": "postgresql",
    "postgresql+psycopg": "postgresql",
    "mysql+pymysql": "mysql",
    "mariadb+pymysql": "mariadb",
    "sqlite+pysqlite": "sqlite",
}


def configured_url(context: ScanContext) -> str | None:
    env_key = context.options.get("url_env", "DATABASE_URL")
    if not isinstance(env_key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", env_key):
        raise ConfigurationError("Provide a valid database URL environment variable name.")
    configured = os.getenv(env_key) or context.options.get("url")
    if configured is not None:
        if not isinstance(configured, str):
            raise ConfigurationError("Provide a database URL string.")
        return configured or None
    env_file = context.input(context.config.section("env").get("file", ".env"))
    if env_file.is_file():
        content = read_text(env_file, context.config.max_input_bytes)
        matches = [
            binding.value
            for binding in parse_stream(io.StringIO(content))
            if binding.key == env_key and not binding.error
        ]
        if len(matches) > 1:
            raise ConfigurationError("Database URL is declared more than once in the dotenv file.")
        if matches:
            return matches[0] or None

    return None


def parse_connection(raw: str, context: ScanContext) -> Connection:
    if not valid_database_url(raw):
        raise ConfigurationError("Database URL format is invalid.")
    url = urlsplit(raw)
    scheme = ALIASES.get(url.scheme, url.scheme)
    if url.query or url.fragment:
        raise ConfigurationError("Database URL query options and fragments are unsupported.")
    tls = context.options.get("tls", scheme not in {"redis", "sqlite"})
    if not isinstance(tls, bool) or (scheme == "rediss" and not tls):
        raise ConfigurationError("Database TLS configuration is invalid.")
    if scheme == "sqlite":
        if not url.path.startswith("/") or url.path.startswith("//"):
            raise ConfigurationError("Use sqlite:///relative/path.db.")
        return Connection(scheme, path=context.input(unquote(url.path[1:])), tls=False)
    host = url.hostname or ""
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ConfigurationError("The database hostname is invalid.") from None
        if not re.fullmatch(r"(?=.{1,253}\.?$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?", host):
            raise ConfigurationError("The database hostname is invalid.") from None
    database = unquote(url.path.removeprefix("/"))
    if any(
        ord(character) < 32
        for value in (database, unquote(url.username or ""), unquote(url.password or ""))
        for character in value
    ):
        raise ConfigurationError("Database URL components contain invalid control characters.")
    if scheme in {"postgresql", "mysql", "mariadb"} and (
        not database
        or "/" in database
        or "=" in database
        or database.lower().startswith(("postgres:", "postgresql:"))
    ):
        raise ConfigurationError("Specify a simple database name in the URL path.")
    if scheme in {"redis", "rediss"} and database and (not re.fullmatch(r"[0-9]{1,6}", database)):
        raise ConfigurationError("The Redis database index is invalid.")
    if scheme == "mongodb+srv" and url.port is not None:
        raise ConfigurationError("MongoDB SRV uses DNS service ports.")
    return Connection(
        scheme,
        host,
        url.port or ADAPTERS[scheme][1],
        database,
        unquote(url.username) if url.username else None,
        unquote(url.password) if url.password else None,
        tls=tls,
    )


def connection_error(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, ssl.SSLError):
        return (
            "Database TLS verification failed",
            "Check the server certificate, hostname and trust store.",
        )
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return (
            "Database connection timed out",
            "Check network reachability, server availability and the configured timeout.",
        )
    if isinstance(exc, FileNotFoundError):
        return (
            "Database is missing or has no visible collections",
            "Check the database name, path and permissions.",
        )
    if isinstance(exc, socket.gaierror):
        return (
            "Database hostname cannot be resolved",
            "Check DNS settings and the configured hostname.",
        )
    # Driver exception text can contain credentials. Inspect it locally without reporting it.
    text = str(exc).lower()
    code = getattr(exc, "sqlstate", None) or getattr(exc, "code", None)
    if not code and exc.args and isinstance(exc.args[0], int):
        code = exc.args[0]
    if "certificate" in text or "ssl" in text or "tls" in text:
        return (
            "Database TLS verification failed",
            "Check the server certificate, hostname and trust store.",
        )
    if code in ("28P01", "28000", 1045, 18, 13) or any(
        word in text
        for word in ("authentication", "access denied", "password", "wrongpass", "noauth")
    ):
        return (
            "Database authentication failed",
            "Verify the credentials and least-privilege database grants.",
        )
    if code in ("3D000", 1049) or "unknown database" in text or "does not exist" in text:
        return "Database does not exist", "Check the database name and provisioning."
    if "timed out" in text or "timeout" in text:
        return "Database connection timed out", "Check reachability and the configured timeout."
    return (
        "Database connection failed",
        "Check the service, host, port, database name and client settings.",
    )


class DatabaseDoctor(DoctorModule):
    name = "database"

    def inspect(self, context: ScanContext) -> list[Finding]:
        findings = self._pool(context)
        raw = configured_url(context)
        if raw is None:
            return [
                *findings,
                self.finding("DB001", "No database target configured", status=Status.SKIPPED),
            ]
        connection = parse_connection(raw, context)
        adapter, _, extra = ADAPTERS[connection.scheme]
        if connection.scheme != "sqlite" and not context.permissions.network:
            return [
                *findings,
                self.finding(
                    "DB002",
                    "Database network connection requires permission",
                    status=Status.SKIPPED,
                ),
            ]
        if connection.scheme != "sqlite" and not connection.tls:
            findings.append(
                self.finding(
                    "DB007",
                    "Database transport TLS is disabled",
                    severity=Severity.MEDIUM,
                    recommendation="Enable certificate-verified TLS outside trusted local development networks.",
                )
            )
        start = time.monotonic()
        try:
            version = adapter.probe(connection, context.remaining())
        except DriverUnavailable:
            findings.append(
                self.finding(
                    "DB003",
                    "Optional database driver is unavailable",
                    status=Status.SKIPPED,
                    recommendation=f"Install devdoctor-toolkit[{extra}] in the intended environment.",
                )
            )
        except Exception as exc:
            title, recommendation = connection_error(exc)
            findings.append(
                self.finding(
                    "DB004",
                    title,
                    status=Status.FAIL,
                    severity=Severity.MEDIUM,
                    recommendation=recommendation,
                )
            )
        else:
            elapsed = (time.monotonic() - start) * 1000
            match = re.match(r"^\d+(?:\.\d+){1,3}", version)
            version_evidence = f" Server version {match[0]}." if match else ""
            findings.append(
                self.finding(
                    "DB000",
                    "Database connection succeeded",
                    status=Status.PASS,
                    evidence=f"{elapsed:.1f} ms.{version_evidence}",
                )
            )
            if not match:
                findings.append(
                    self.finding("DB006", "Database version was unavailable", status=Status.SKIPPED)
                )
        return findings

    def _pool(self, context: ScanContext) -> list[Finding]:
        pool = context.options.get("pool")
        if pool is None:
            return []
        if not isinstance(pool, dict):
            raise ConfigurationError("Database pool options must be a table.")
        minimum, maximum = pool.get("min_size", 0), pool.get("max_size", 10)
        capacity, workers = pool.get("server_limit", 100), pool.get("workers", 1)
        values = (minimum, maximum, capacity, workers)
        if (
            any(type(value) is not int for value in values)
            or not 0 <= minimum <= maximum
            or min(maximum, capacity, workers) <= 0
        ):
            return [
                self.finding(
                    "DB005",
                    "Invalid connection pool sizing",
                    recommendation="Check minimum, maximum, worker count and server limits.",
                )
            ]
        if maximum * workers >= capacity:
            return [
                self.finding(
                    "DB005",
                    "Connection pools may exhaust the server limit",
                    severity=Severity.MEDIUM,
                    recommendation="Budget headroom for other clients and reduce each worker's pool size.",
                )
            ]
        return [
            self.finding(
                "DB005", "Configured pool fits the declared server limit", status=Status.PASS
            )
        ]
