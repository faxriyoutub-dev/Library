from __future__ import annotations

import io
import re
from pathlib import Path
from urllib.parse import urlsplit

from dotenv.parser import parse_stream

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, Severity, Status
from devdoctor.utils.safety import read_text

TRUE = {"1", "true", "yes", "on"}
FALSE = {"0", "false", "no", "off"}
DATABASE_SCHEMES = {
    "postgres",
    "postgresql",
    "postgresql+psycopg",
    "mysql",
    "mysql+pymysql",
    "mariadb",
    "mariadb+pymysql",
    "sqlite",
    "sqlite+pysqlite",
    "mongodb",
    "mongodb+srv",
    "redis",
    "rediss",
}


def valid_database_url(value: str) -> bool:
    try:
        url = urlsplit(value)
        scheme = url.scheme.lower()
        port = url.port
        if scheme not in DATABASE_SCHEMES or any(character.isspace() for character in value):
            return False
        if port == 0:
            return False
        if scheme.startswith("sqlite"):
            return not url.netloc and bool(url.path.rstrip("/"))
        return bool(url.hostname)
    except ValueError:
        return False


class EnvironmentDoctor(DoctorModule):
    name = "env"

    def inspect(self, context: ScanContext) -> list[Finding]:
        path = context.input(context.options.get("file", ".env"))
        example = context.input(context.options.get("example", ".env.example"))
        relative = path.relative_to(context.root).as_posix()
        if not path.is_file():
            return [
                self.finding(
                    "ENV001",
                    "Environment file is missing",
                    file_path=relative,
                    status=Status.SKIPPED,
                    recommendation="Create a local .env from the project template.",
                )
            ]

        findings: list[Finding] = []

        def read(path: Path) -> dict[str, tuple[str, int]]:
            values: dict[str, tuple[str, int]] = {}
            name = path.relative_to(context.root).as_posix()
            for binding in parse_stream(
                io.StringIO(read_text(path, context.config.max_input_bytes))
            ):
                context.remaining()
                line = binding.original.line
                if binding.error or (
                    binding.key is not None
                    and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", binding.key)
                ):
                    findings.append(
                        self.finding(
                            "ENV002",
                            "Invalid environment declaration",
                            file_path=name,
                            line_number=line,
                            recommendation="Use a valid variable name followed by an equals sign and value.",
                        )
                    )
                elif binding.key is not None:
                    if binding.key in values:
                        findings.append(
                            self.finding(
                                "ENV003",
                                "Duplicate environment variable",
                                file_path=name,
                                line_number=line,
                                recommendation="Keep a single declaration for this variable.",
                            )
                        )
                    values[binding.key] = (binding.value or "", line)
            return values

        values = read(path)
        template = read(example) if example.is_file() else {}
        required = context.options.get("required", [])
        if not isinstance(required, list) or any(not isinstance(key, str) for key in required):
            raise ConfigurationError("Environment required keys must be a list of names.")
        for key in sorted(set(required) | template.keys()):
            if key not in values:
                findings.append(
                    self.finding(
                        "ENV004",
                        f"Required variable {key} is missing",
                        file_path=relative,
                        recommendation="Set the variable through your deployment configuration.",
                    )
                )
        if "SECRET_KEY" not in values:
            findings.append(
                self.finding(
                    "ENV005",
                    "SECRET_KEY is missing",
                    file_path=relative,
                    recommendation="Set a generated secret if the application signs sessions or tokens.",
                )
            )
        production = any(
            values.get(key, ("", 0))[0].lower() in {"production", "prod"}
            for key in ("ENV", "APP_ENV", "ENVIRONMENT", "DJANGO_ENV", "FLASK_ENV")
        )
        for key, (value, line) in values.items():
            upper = key.upper()
            issue = ""
            severity = Severity.LOW
            if not value.strip():
                issue = "Environment variable has an empty value"
            elif upper == "PORT" or upper.endswith("_PORT"):
                if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                    issue = "Port must be between 1 and 65535"
            elif upper in {
                "DATABASE_URL",
                "DB_URL",
                "REDIS_URL",
                "MONGODB_URL",
                "MONGO_URL",
            } and not valid_database_url(value):
                issue = "Database URL has an invalid format"
            elif upper == "DEBUG" and value.lower() not in TRUE | FALSE:
                issue = "DEBUG must be a supported boolean value"
            elif upper == "DEBUG" and production and value.lower() in TRUE:
                issue, severity = "Debug mode is enabled in production", Severity.HIGH
            elif upper == "SECRET_KEY" and (
                len(value) < 32
                or value.lower() in {"change-me", "changeme", "secret", "development"}
            ):
                issue, severity = (
                    "SECRET_KEY appears weak",
                    Severity.HIGH if production else Severity.MEDIUM,
                )
            elif (
                production
                and upper in {"ALLOWED_HOSTS", "CORS_ALLOWED_ORIGINS", "CORS_ALLOW_ALL_ORIGINS"}
                and ("*" in value or (upper == "CORS_ALLOW_ALL_ORIGINS" and value.lower() in TRUE))
            ):
                issue, severity = "Production host or origin policy is unrestricted", Severity.HIGH
            if issue:
                findings.append(
                    self.finding(
                        "ENV006",
                        issue,
                        severity=severity,
                        file_path=relative,
                        line_number=line,
                        recommendation="Correct this declaration in your deployment settings.",
                    )
                )
        if template:
            unexpected = len(values.keys() - template.keys())
            if unexpected:
                findings.append(
                    self.finding(
                        "ENV007",
                        "Environment contains variables absent from the template",
                        file_path=relative,
                        evidence=f"{unexpected} additional declarations.",
                        recommendation="Document new variables in the example without including values.",
                    )
                )
        else:
            findings.append(
                self.finding("ENV008", "Template comparison unavailable", status=Status.SKIPPED)
            )
        if not any(item.status == Status.WARNING for item in findings):
            findings.insert(
                0,
                self.finding(
                    "ENV000",
                    "Environment declarations validated",
                    status=Status.PASS,
                    file_path=relative,
                ),
            )
        return findings
