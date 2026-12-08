import json
import sqlite3
from contextlib import closing

import pytest

from devdoctor import (
    DatabaseDoctor,
    DependencyDoctor,
    DevDoctor,
    EnvironmentDoctor,
    FileDoctor,
    LogDoctor,
    Permissions,
    QueryDoctor,
    SecurityDoctor,
    Status,
)
from devdoctor.modules.database import connection_error
from devdoctor.modules.environment import valid_database_url


def codes(result):
    return {item.rule_id for item in result.findings}


def test_environment_rules_and_redaction(project):
    root = project(
        **{
            ".env": "DEBUG=yes\nAPP_ENV=prod\nAPP_PORT=70000\nPASSWORD=private-test-value\nDEBUG=on\nSECRET_KEY=short\nEMPTY=\nBAD NAME=oops\nDATABASE_URL=postgresql://user:db-secret@\n",
            ".env.example": "MISSING=\n",
        }
    )
    result = EnvironmentDoctor(root).check()
    assert {"ENV002", "ENV003", "ENV004", "ENV006", "ENV007"} <= codes(result)
    assert "Debug mode is enabled in production" in {item.title for item in result.findings}
    assert "private-test-value" not in json.dumps(result.to_dict())
    assert "db-secret" not in json.dumps(result.to_dict())
    assert not any(item.status == Status.PASS for item in result.findings)


@pytest.mark.parametrize(
    ("url", "valid"),
    [
        ("sqlite:///data.sqlite", True),
        ("postgres://localhost:5432/main", True),
        ("redis://localhost:bad", False),
        ("https://example.test/x", False),
        ("postgres://localhost:0/db", False),
        ("postgres://", False),
        ("sqlite://localhost/path", False),
        ("postgres://[invalid/db", False),
    ],
)
def test_url_validation(url, valid):
    assert valid_database_url(url) is valid


def test_good_environment_and_missing(project):
    root = project()
    assert EnvironmentDoctor(root).check().findings[0].status == Status.SKIPPED
    project(**{".env": "SECRET_KEY=" + "a" * 40 + "\nDEBUG=false\n"})
    result = EnvironmentDoctor(root).check()
    assert {"ENV000", "ENV008"} <= codes(result)


def test_db_sqlite_uses_readonly(project, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    root = project(
        **{
            "devdoctor.toml": '[database]\nurl="sqlite:///data.db"\n[database.pool]\nmax_size=4\nworkers=2\nserver_limit=20\n'
        }
    )
    path = root / "data.db"
    with closing(sqlite3.connect(path)) as session:
        session.execute("create table sample (number integer)")
        session.commit()
    initial = path.read_bytes()
    result = DatabaseDoctor(root).check()
    assert {"DB000", "DB005"} <= codes(result)
    assert path.read_bytes() == initial
    path.unlink()
    result = DatabaseDoctor(root).check()
    assert "DB004" in codes(result) and not path.exists()


def test_db_network_opt_in_and_pool(project, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://user:opaque-private-value@localhost:5432/main")
    root = project(**{"devdoctor.toml": "[database]\ntls=false\n[database.pool]\nworkers=20\n"})
    result = DatabaseDoctor(root).check()
    assert codes(result) == {"DB002", "DB005"}
    assert "opaque-private-value" not in str(result.to_dict())
    from devdoctor.modules import database

    def reject(*args):
        raise RuntimeError("password opaque-private-value invalid")

    monkeypatch.setattr(database.PostgreSQLAdapter, "probe", reject)
    result = DatabaseDoctor(root, permissions=Permissions(network=True)).check()
    assert {"DB004", "DB007"} <= codes(result)
    assert "Database authentication failed" in {item.title for item in result.findings}
    assert "opaque-private-value" not in str(result.to_dict())


@pytest.mark.parametrize(
    ("error", "fragment"),
    [
        (TimeoutError(), "timed out"),
        (FileNotFoundError(), "missing"),
        (RuntimeError(1049, "unknown database"), "does not exist"),
        (RuntimeError("certificate failure"), "TLS"),
        (RuntimeError("generic"), "failed"),
    ],
)
def test_database_classification(error, fragment):
    assert fragment in connection_error(error)[0]


def test_security_ast_and_no_import(project):
    root = project(
        **{
            "settings.py": "import pathlib\nimport httpx as client\nimport subprocess as p\npathlib.Path('marker').touch()\nDEBUG=True\nALLOWED_HOSTS=['*']\nCORS_ALLOW_ALL_ORIGINS=True\nAPI_KEY='opaque-credential'\neval(command)\np.run(command, shell=True)\nclient.get('http://example.test', verify=False)\ncursor.execute(f'SELECT a FROM t WHERE a={value}')\nBOT_TOKEN='123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234'\n# -----BEGIN PRIVATE KEY-----\n",
            ".env": "PASSWORD=not-for-report",
            "broken.py": "x = [",
            "config.toml": 'key = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"',
        }
    )
    result = SecurityDoctor(root).check()
    assert {f"SEC{number:03}" for number in range(1, 13)} | {
        "SEC014",
        "SEC015",
        "SEC016",
        "SEC017",
        "SEC018",
    } <= codes(result)
    data = json.dumps(result.to_dict())
    assert not (root / "marker").exists()
    for secret in ("opaque-credential", "not-for-report", "123456789:", "http://example.test"):
        assert secret not in data
    assert any(item.fix_available for item in result.findings)


def test_dependencies_manifests(project):
    root = project(
        **{
            "requirements.txt": "pytest<1\npytest>=2\n-r nested.txt\n-r ../external-secrets.txt\n-e git+https://test.invalid/repo\npackaging @ https://token@test.invalid/file.whl\n",
            "nested.txt": "unlikely-test-absent-pkg==1\n-r requirements.txt\n",
            "pyproject.toml": "[project]\nrequires-python='>=99'\ndependencies=['packaging']\n[project.optional-dependencies]\ntest=['pytest']\n",
            "app.py": "import os",
        }
    )
    result = DependencyDoctor(root).check()
    assert {
        "DEP001",
        "DEP002",
        "DEP003",
        "DEP004",
        "DEP005",
        "DEP006",
        "DEP008",
        "DEP009",
        "DEP010",
        "DEP011",
        "DEP012",
    } <= codes(result)
    assert "token@" not in str(result.to_dict())


def test_streaming_log_groups(project):
    root = project(
        **{
            "events.log": (
                "WARNING HTTP request id 123\nWARNING HTTP request id 456\n"
                "Traceback (most recent call last):\n  secret source here\nTimeoutError: password=private-test-value\n"
                "ERROR database connection refused\nERROR MemoryError\n"
                + "x" * 70000
                + "\nERROR generic\n"
            )
        }
    )
    result = LogDoctor(root).check()
    assert len(result.findings) == 6
    assert "9 lines" in result.findings[0].evidence
    assert "1 oversized" in result.findings[0].evidence
    assert any(item.evidence == "2 occurrences." for item in result.findings)
    assert "private-test-value" not in str(result.to_dict())


def test_query_and_orm_findings(project):
    root = project(
        **{
            "q.sql": "SELECT u.* FROM users u JOIN accounts a WHERE a.id=1;",
            "plan.json": '[{"Plan":{"Node Type":"Seq Scan","Relation Name":"private_table"}}]',
            "devdoctor.toml": '[query]\ndialect="postgres"\nplan="plan.json"\n',
        }
    )
    doctor = QueryDoctor(root)
    assert {"SQL002", "SQL003", "SQL004", "SQL007"} <= codes(doctor.check())
    assert doctor.analyze_sql("SELECT id FROM users")[0].status == Status.PASS
    assert doctor.analyze_sql("SELECT [", dialect="postgres")[0].status == Status.SKIPPED
    django = [
        {"sql": f"select id from things where id={index}", "time": "0.500"} for index in range(3)
    ]
    assert {"SQL005", "SQL006"} == {item.rule_id for item in doctor.analyze_django(django)}
    assert (
        doctor.analyze_sqlalchemy([{"sql": "select 1", "duration_ms": 1}])[0].status == Status.PASS
    )
    assert doctor.analyze_plan({"unrelated": []})[0].status == Status.SKIPPED


def test_file_inventory_and_stats(project):
    root = project(
        **{
            ".gitignore": "*.tmp\n!important.tmp\nnested/\n",
            "ignore.tmp": "unused",
            "important.tmp": "abc",
            "copy.bin": "abc",
            "empty.txt": "",
            "nested/keep.py": "import django",
            ".venv/ignore.py": "import flask",
            "old/theme.css": "abcdefg",
            "devdoctor.toml": '[files]\nlarge_bytes=3\nchecksums=["copy.bin", "missing"]\n',
        }
    )
    result = FileDoctor(root).check()
    assert {"FILE000", "FILE002", "FILE003", "FILE004", "FILE005", "FILE006", "FILE007"} <= codes(
        result
    )
    assert "ignore.tmp" not in str(result.to_dict())
    assert "nested/keep.py" not in str(result.to_dict())
    assert (root / "important.tmp").exists()


def test_all_and_frameworks(project):
    root = project(
        **{
            "Dockerfile": "FROM python:3.12\n",
            "compose.yml": "services: {}\n",
            "main.py": "import aiogram, celery, django, fastapi, flask, redis, sqlalchemy\nimport rest_framework\n",
        }
    )
    result = DevDoctor(root).scan()
    assert set(result.frameworks) == {
        "Aiogram",
        "Celery",
        "Django",
        "Docker",
        "Docker Compose",
        "Django REST Framework",
        "FastAPI",
        "Flask",
        "Redis",
        "SQLAlchemy",
    }
    assert {item.module for item in result.findings} == {
        "api",
        "backup",
        "database",
        "dependencies",
        "env",
        "files",
        "logs",
        "query",
        "security",
    }
    assert result.summary()["ERROR"] == 0
