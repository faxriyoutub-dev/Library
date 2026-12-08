from __future__ import annotations

import asyncio
import json
import math
import os
import re
import time
from collections.abc import AsyncIterator, Callable
from importlib import import_module
from typing import Any, NoReturn
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry

from devdoctor.core.exceptions import ConfigurationError
from devdoctor.core.interfaces import DoctorModule, ScanContext
from devdoctor.core.models import Finding, ScanResult, Severity, Status
from devdoctor.utils.safety import read_text

SAFE = {"HEAD", "GET"}
METHODS = SAFE | {"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}


def _invalid_constant(value: str) -> Any:
    raise ValueError("Non-finite numbers are outside the JSON grammar.")


def _local_references(document: Any) -> None:
    # Restrict schema references to JSON pointers within this document.
    pending = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (
                    not isinstance(item, str) or not item.startswith("#")
                ):
                    raise ConfigurationError("External schema references are unsupported.")
                pending.append(item)
        elif isinstance(value, list):
            pending.extend(value)


def _schema(document: Any) -> Draft202012Validator:
    _local_references(document)
    Draft202012Validator.check_schema(document)
    return Draft202012Validator(document, registry=Registry())


def _deny_reference(uri: str) -> NoReturn:
    raise ConfigurationError("External OpenAPI resource retrieval is disabled.")


class _ClosedHandlers(dict[str, Callable[[str], NoReturn]]):
    # jsonschema-path falls back to network and file I/O for unlisted URI schemes.
    def __contains__(self, key: object) -> bool:
        return True

    def __missing__(self, key: str) -> Callable[[str], NoReturn]:
        return _deny_reference


class APIDoctor(DoctorModule):
    name = "api"

    async def monitor(
        self, *, interval: float = 60, samples: int | None = None
    ) -> AsyncIterator[ScanResult]:
        """Yield health snapshots until the requested count or caller cancellation."""
        if (
            not math.isfinite(interval)
            or not 0.01 <= interval <= 86400
            or (samples is not None and (type(samples) is not int or samples < 1))
        ):
            raise ConfigurationError(
                "Provide a valid monitoring interval and optional positive sample count."
            )
        taken = 0
        while samples is None or taken < samples:
            if taken:
                await asyncio.sleep(interval)
            yield await self.check_async()
            taken += 1

    def inspect(self, context: ScanContext) -> list[Finding]:
        return asyncio.run(self.run(context))

    async def run(self, context: ScanContext) -> list[Finding]:
        targets = context.options.get("endpoints", [])
        if (
            not isinstance(targets, list)
            or len(targets) > 250
            or any(not isinstance(item, dict) for item in targets)
        ):
            raise ConfigurationError("Configure up to 250 API endpoint tables.")
        findings = await asyncio.to_thread(self._openapi, context)
        if not targets:
            return [
                *findings,
                self.finding("API001", "No API endpoints configured", status=Status.SKIPPED),
            ]
        if not context.permissions.network:
            return [
                *findings,
                self.finding(
                    "API002", "API requests require network permission", status=Status.SKIPPED
                ),
            ]
        semaphore = asyncio.Semaphore(context.config.concurrency)
        async with httpx.AsyncClient(
            verify=True,
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=context.config.concurrency),
        ) as client:

            async def visit(index: int, target: dict[str, Any]) -> Finding:
                async with semaphore:
                    return await self._endpoint(context, client, index, target)

            outcomes = await asyncio.gather(
                *(visit(index, item) for index, item in enumerate(targets, 1))
            )
        successful = sum(item.status == Status.PASS for item in outcomes)
        tested = sum(item.rule_id in {"API000", "API006", "API007"} for item in outcomes)
        return [
            *findings,
            *outcomes,
            self.finding(
                "API009",
                "API availability summary",
                status=Status.PASS
                if successful == len(targets)
                else Status.SKIPPED
                if not tested
                else Status.WARNING,
                evidence=f"{successful}/{tested} attempted endpoints met expectations. {len(targets) - tested} skipped.",
            ),
        ]

    def _openapi(self, context: ScanContext) -> list[Finding]:
        source = context.options.get("openapi")
        if not source:
            return []
        path = context.input(source)
        location = path.relative_to(context.root).as_posix()
        try:
            document = json.loads(read_text(path, context.config.max_input_bytes))
            version = document["openapi"]
            info, paths = document["info"], document.get("paths", {})
            if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d+", version):
                return [
                    self.finding(
                        "API008",
                        "OpenAPI version is unsupported",
                        status=Status.SKIPPED,
                        file_path=location,
                    )
                ]
            if (
                not isinstance(info["title"], str)
                or not isinstance(info["version"], str)
                or not isinstance(paths, dict)
            ):
                raise ValueError
            operations = 0
            for route, item in paths.items():
                if not route.startswith("/") or not isinstance(item, dict):
                    raise ValueError
                for method in METHODS:
                    operation = item.get(method.lower())
                    if operation is not None:
                        responses = operation["responses"]
                        if (
                            not isinstance(responses, dict)
                            or not responses
                            or any(
                                not re.fullmatch(r"default|[1-5](?:\d{2}|XX)", code)
                                for code in responses
                            )
                        ):
                            raise ValueError
                        operations += 1
                        if version.startswith("3.1."):
                            for response in responses.values():
                                for data in response.get("content", {}).values():
                                    if "schema" in data and "$ref" not in str(data["schema"]):
                                        _schema(data["schema"])
        except Exception:
            return [
                self.finding(
                    "API008",
                    "OpenAPI structure or response schema is invalid",
                    status=Status.FAIL,
                    file_path=location,
                    recommendation="Validate the local OpenAPI JSON against its declared version.",
                )
            ]
        basic = self.finding(
            "API008",
            "OpenAPI path and response structure checked",
            status=Status.PASS,
            file_path=location,
            evidence=f"{operations} operations.",
        )
        try:
            library = import_module("openapi_spec_validator")
            path_type = import_module("jsonschema_path").SchemaPath
            schema_path = path_type.from_dict(document, handlers=_ClosedHandlers())
        except ImportError:
            full = self.finding(
                "API010",
                "Full OpenAPI validation requires the openapi extra",
                status=Status.SKIPPED,
                file_path=location,
            )
        else:
            validate = (
                library.OpenAPIV31SpecValidator
                if version.startswith("3.1.")
                else library.OpenAPIV30SpecValidator
            )
            try:
                _local_references(document)
                validate(schema_path).validate()
            except Exception:
                full = self.finding(
                    "API010",
                    "OpenAPI spec validation failed",
                    status=Status.FAIL,
                    file_path=location,
                    recommendation="Use a valid self-contained OpenAPI document.",
                )
            else:
                full = self.finding(
                    "API010",
                    "OpenAPI document validated with offline reference resolution",
                    status=Status.PASS,
                    file_path=location,
                )
        return [basic, full]

    async def _endpoint(
        self,
        context: ScanContext,
        client: httpx.AsyncClient,
        index: int,
        target: dict[str, Any],
    ) -> Finding:
        label = f"Endpoint {index}"

        def result(
            code: str,
            title: str,
            status: Status,
            evidence: str | None = None,
            recommendation: str = "",
        ) -> Finding:
            return self.finding(
                code,
                f"{label}: {title}",
                status=status,
                evidence=evidence,
                severity=Severity.MEDIUM if status == Status.FAIL else Severity.INFO,
                recommendation=recommendation,
            )

        try:
            url, method = target["url"], target.get("method", "GET").upper()
            parsed = urlsplit(url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.fragment
                or parsed.port == 0
            ):
                raise ValueError
            if method not in METHODS:
                raise ValueError
            expected = target.get("expected_status", [200])
            headers = target.get("required_headers", [])
            max_ms = target.get("max_ms")
            if (
                not isinstance(expected, list)
                or not expected
                or any(type(code) is not int or not 100 <= code <= 599 for code in expected)
            ):
                raise ValueError
            if not isinstance(headers, list) or any(
                not isinstance(header, str) for header in headers
            ):
                raise ValueError
            if max_ms is not None and (
                type(max_ms) not in (int, float) or not 0 < max_ms <= 300000
            ):
                raise ValueError
            if method == "HEAD" and (target.get("json") or "schema" in target):
                raise ValueError
            validator = _schema(target["schema"]) if "schema" in target else None
        except Exception:
            return result("API003", "Invalid endpoint settings", Status.ERROR)

        if method not in SAFE and not context.permissions.unsafe_http:
            return result("API004", "HTTP method requires explicit permission", Status.SKIPPED)
        bearer = target.get("bearer_env")
        auth_headers = {"Accept-Encoding": "identity"}
        if bearer is not None:
            origin = f"https://{parsed.hostname}" + (
                f":{parsed.port}" if parsed.port not in {None, 443} else ""
            )
            if not isinstance(bearer, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", bearer):
                return result("API005", "Invalid credential environment variable", Status.ERROR)
            if parsed.scheme != "https" or origin not in context.permissions.credential_origins:
                return result(
                    "API005", "Credential origin was not explicitly approved", Status.SKIPPED
                )
            secret = os.getenv(bearer)
            if not secret or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", secret):
                return result("API005", "Bearer authentication is missing or invalid", Status.ERROR)
            auth_headers["Authorization"] = "Bearer " + secret
        start = time.monotonic()
        try:
            async with client.stream(
                method, url, headers=auth_headers, timeout=context.remaining()
            ) as response:
                latency = (time.monotonic() - start) * 1000
                evidence = (
                    f"HTTP {response.status_code}, {latency:.1f} ms to headers, {len(response.headers)} headers. "
                    + (
                        "HTTPS certificate verification enabled."
                        if parsed.scheme == "https"
                        else "Plain HTTP."
                    )
                )
                if response.status_code not in expected:
                    return result(
                        "API006",
                        "Unexpected HTTP status",
                        Status.FAIL,
                        evidence,
                        "Check route health, authorization and the expected status codes.",
                    )
                if any(name not in response.headers for name in headers):
                    return result(
                        "API006", "Required response headers are missing", Status.FAIL, evidence
                    )
                if max_ms is not None and latency > max_ms:
                    return result(
                        "API006", "Response latency exceeded the budget", Status.FAIL, evidence
                    )
                if target.get("json") or validator is not None:
                    encoding = response.headers.get("content-encoding", "identity").lower()
                    length = response.headers.get("content-length", "")
                    if encoding != "identity" or (
                        length.isascii()
                        and length.isdecimal()
                        and (len(length) > 10 or int(length) > context.config.max_input_bytes)
                    ):
                        return result(
                            "API007",
                            "JSON body exceeds validation limits or uses unrequested compression",
                            Status.SKIPPED,
                            evidence,
                        )
                    content = bytearray()
                    async for block in response.aiter_bytes(chunk_size=65536):
                        context.remaining()
                        content.extend(block)
                        if len(content) > context.config.max_input_bytes:
                            return result(
                                "API007",
                                "JSON body exceeds the validation limit",
                                Status.SKIPPED,
                                evidence,
                            )
                    try:
                        payload = json.loads(content, parse_constant=_invalid_constant)
                        if validator is not None:
                            validator.validate(payload)
                    except Exception:
                        return result(
                            "API007",
                            "Response JSON or schema validation failed",
                            Status.FAIL,
                            evidence,
                        )
        except (httpx.TimeoutException, TimeoutError):
            return result(
                "API006",
                "Request timed out",
                Status.FAIL,
                recommendation="Check endpoint availability and request deadlines.",
            )
        except (httpx.HTTPError, ValueError):
            return result(
                "API006",
                "Connection or TLS verification failed",
                Status.FAIL,
                recommendation="Check connectivity, certificates and the configured hostname.",
            )
        return result("API000", "Endpoint met configured expectations", Status.PASS, evidence)
