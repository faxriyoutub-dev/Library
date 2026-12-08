from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from devdoctor import DatabaseDoctor, Permissions, SecurityDoctor


def test_dotenv_database_is_local_readonly(project, monkeypatch):
    monkeypatch.delenv("PRIVATE_TEST_DB", raising=False)
    root = project(
        **{
            "devdoctor.toml": '[env]\nfile="settings.env"\n[database]\nurl_env="PRIVATE_TEST_DB"\n',
            "settings.env": "PRIVATE_TEST_DB=sqlite:///local.db\n",
        }
    )
    with closing(sqlite3.connect(root / "local.db")) as session:
        session.execute("create table example (n integer)")
        session.commit()
    assert DatabaseDoctor(root).check().findings[0].rule_id == "DB000"
    project(
        **{
            "settings.env": "PRIVATE_TEST_DB=sqlite:///local.db\nPRIVATE_TEST_DB=postgres://example.test/main\n",
        }
    )
    assert DatabaseDoctor(root).check().findings[0].rule_id == "CORE002"


def test_real_bandit_process(project):
    pytest.importorskip("bandit")
    root = project(**{"sample.py": 'def inspect_demo():\n    return eval("1 + 1")\n'})
    result = SecurityDoctor(root, permissions=Permissions(local_tools=True)).check()
    matches = [item for item in result.findings if item.rule_id == "BANDIT-B307"]
    assert matches and matches[0].file_path == "sample.py" and matches[0].line_number == 2
    assert "1 + 1" not in str(result.to_dict())
