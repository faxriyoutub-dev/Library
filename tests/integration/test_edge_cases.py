import asyncio
import json
from pathlib import Path

import httpx
import pytest

from devdoctor import (
    APIDoctor,
    DatabaseDoctor,
    DevDoctor,
    FileDoctor,
    LogDoctor,
    Permissions,
    QueryDoctor,
    Status,
)
from devdoctor.core.exceptions import ConfigurationError
from devdoctor.modules import api, database
from devdoctor.utils.safety import project_path


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test/db",
        "redis://localhost/noindex",
        "postgresql://localhost/db?service=outside",
        "postgresql://local,remote/current",
        "postgresql://localhost/%00db",
        "postgresql://localhost/db%3dtarget",
        "mongodb+srv://localhost:27017/main",
        "sqlite:////absolute.db",
    ],
)
def test_database_rejects_unsupported_url_components(project, monkeypatch, url):
    monkeypatch.setenv("DATABASE_URL", url)
    result = DatabaseDoctor(project(), permissions=Permissions(network=True)).check()
    assert result.findings[0].rule_id == "CORE002"


def test_invalid_pool_and_missing_server_version(project, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "redis://localhost/0")
    monkeypatch.setattr(database.RedisAdapter, "probe", lambda *args: "unknown")
    root = project(**{"devdoctor.toml": "[database.pool]\nmax_size=1\nmin_size=3\n"})
    result = DatabaseDoctor(root, permissions=Permissions(network=True)).check()
    assert {item.rule_id for item in result.findings} == {"DB005", "DB007", "DB000", "DB006"}
    assert "Invalid connection pool sizing" in {item.title for item in result.findings}


def test_openapi_fixture_passes_optional_validator(project):
    pytest.importorskip("openapi_spec_validator")
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "openapi.json"
    root = project(
        **{
            "openapi.json": fixture.read_text(encoding="utf-8"),
            "devdoctor.toml": '[api]\nopenapi="openapi.json"\n',
        }
    )
    result = APIDoctor(root).check()
    validated = next(item for item in result.findings if item.rule_id == "API010")
    assert validated.status == Status.PASS

    document = json.loads(fixture.read_text(encoding="utf-8"))
    document["paths"]["/ready"]["get"]["responses"]["200"] = {
        "$ref": "https://invalid.example/no-resolver"
    }

    def forbid(*args, **kwargs):
        pytest.fail("External reference attempted HTTP access")

    monkeypatch_library = pytest.MonkeyPatch()
    with monkeypatch_library.context() as patch:
        import requests

        patch.setattr(requests.sessions.Session, "request", forbid)
        project(**{"openapi.json": json.dumps(document)})
        result = APIDoctor(root).check()
        assert any(
            item.rule_id == "API010" and item.status == Status.FAIL for item in result.findings
        )


def test_api_json_data_and_latency_boundaries(project, monkeypatch):
    actual = httpx.AsyncClient

    async def response(request):
        if request.url.path == "/latency":
            await asyncio.sleep(0.03)
        if request.url.path == "/nonfinite":
            return httpx.Response(200, content=b'{"number": NaN}')
        if request.url.path == "/compressed":
            return httpx.Response(
                200, headers={"Content-Encoding": "gzip", "Content-Length": "1024"}
            )
        return httpx.Response(200, json={"number": 7})

    monkeypatch.setattr(
        api.httpx,
        "AsyncClient",
        lambda **options: actual(transport=httpx.MockTransport(response), **options),
    )
    root = project(
        **{
            "devdoctor.toml": """
[[api.endpoints]]
url="https://example.test/nonfinite"
json=true
[[api.endpoints]]
url="https://example.test/compressed"
json=true
[[api.endpoints]]
url="https://example.test/latency"
max_ms=1
[[api.endpoints]]
url="https://example.test/schema"
json=true
schema={type="object", properties={number={type="string"}}}
"""
        }
    )
    result = APIDoctor(root, permissions=Permissions(network=True)).check()
    assert [item.status for item in result.findings] == [
        Status.FAIL,
        Status.SKIPPED,
        Status.FAIL,
        Status.FAIL,
        Status.WARNING,
    ]


def test_query_join_and_invalid_inputs(project):
    root = project(
        **{
            "devdoctor.toml": '[query]\npaths=["missing.sql","select.sql"]\nplan="invalid.json"\n',
            "select.sql": "SELECT a.id FROM a LEFT JOIN b ON a.id=b.id WHERE a.id >= 5",
            "invalid.json": "{broken",
        }
    )
    result = QueryDoctor(root).check()
    assert {"SQL001", "SQL004", "SQL008", "SQL009"} <= {item.rule_id for item in result.findings}
    doctor = QueryDoctor(root)
    assert doctor.analyze_sql("   ")[0].status == Status.SKIPPED
    assert (
        doctor.analyze_samples([{"sql": "SELECT [", "duration_ms": 0}])[0].status == Status.SKIPPED
    )
    assert doctor.analyze_plan([{"access_type": "ALL"}])[0].rule_id == "SQL007"
    assert doctor.analyze_django([{"sql": "select 1", "time": "bad"}])[0].status == Status.PASS


def test_nested_ignore_reinclusion_and_broken_links(project):
    root = project(
        **{
            ".gitignore": "*.tmp\n",
            "nested/.gitignore": "!keep.tmp\n",
            "nested/keep.tmp": "one",
            "nested/other.tmp": "two",
        }
    )
    link = root / "broken"
    try:
        link.symlink_to(root / "absent")
    except OSError:
        pytest.skip("Windows symlink permission is unavailable")
    result = FileDoctor(root).check()
    assert any(item.rule_id == "FILE001" and item.file_path == "broken" for item in result.findings)
    assert any(
        item.rule_id == "FILE004" and item.file_path == "nested/keep.tmp"
        for item in result.findings
    )
    assert not any(item.file_path == "nested/other.tmp" for item in result.findings)
    with pytest.raises(ConfigurationError):
        project_path(root, "broken")


def test_logs_configuration_and_missing_stream(project):
    root = project(
        **{
            "devdoctor.toml": '[logs]\npaths=["missing.log", "app.log"]\n',
            "app.log": "Traceback (most recent call last):\n  incomplete frame\n",
        }
    )
    result = LogDoctor(root).check()
    assert any(item.rule_id == "LOG002" for item in result.findings)
    assert any(item.rule_id == "LOG003" and item.line_number == 1 for item in result.findings)


def test_docker_security_rules(project):
    root = project(
        **{
            "Dockerfile": "FROM python:3.12\nUSER root\n",
            "compose.yaml": "services:\n  api:\n    privileged: true # review\n",
            "app.py": "def status(): return True\n",
        }
    )
    result = DevDoctor(root).scan("security")
    assert {"SEC019", "SEC020"} <= {item.rule_id for item in result.findings}
    assert set(result.frameworks) == {"Docker", "Docker Compose"}


def test_api_monitor_samples(project):
    async def sample():
        doctor = APIDoctor(project())
        snapshots = [item async for item in doctor.monitor(interval=0.01, samples=2)]
        assert len(snapshots) == 2
        assert all(item.findings[0].rule_id == "API001" for item in snapshots)
        with pytest.raises(ConfigurationError):
            await anext(doctor.monitor(interval=0))

    asyncio.run(sample())
