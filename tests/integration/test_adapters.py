from unittest.mock import MagicMock

import pytest

from devdoctor import DatabaseDoctor, Permissions
from devdoctor.adapters import mongodb, mysql, postgresql, redis
from devdoctor.adapters.base import DriverUnavailable, driver


@pytest.mark.parametrize(
    ("transport", "factory", "uri", "version"),
    [
        (postgresql, "connect", "postgresql://user:fixture@localhost/main", "16.3"),
        (mysql, "connect", "mysql://user:fixture@localhost/main", "8.4"),
        (mysql, "connect", "mariadb://user:fixture@localhost/main", "11.4"),
        (mongodb, "MongoClient", "mongodb://user:fixture@[::1]/main", "7.1"),
        (redis, "Redis", "rediss://user:fixture@localhost/1", "7.4"),
    ],
)
def test_optional_database_transports(project, monkeypatch, transport, factory, uri, version):
    module = MagicMock()
    create = getattr(module, factory)
    session = create.return_value.__enter__.return_value
    session.execute.return_value.fetchone.return_value = (version,)
    session.info.return_value = {"redis_version": version}
    session.server_info.return_value = {"version": version}
    session.__getitem__.return_value.list_collections.return_value.__enter__.return_value.__next__.return_value = {
        "name": "synthetic"
    }
    create.return_value.cursor.return_value.__enter__.return_value.fetchone.return_value = (
        version,
    )
    monkeypatch.setattr(transport, "driver", lambda name: module)
    monkeypatch.setenv("DATABASE_URL", uri)
    result = DatabaseDoctor(project(), permissions=Permissions(network=True)).check()
    assert result.findings[0].rule_id == "DB000"
    assert version in result.findings[0].evidence
    assert create.call_count == 1
    assert "fixture" not in str(result.to_dict())


def test_missing_driver(project, monkeypatch):
    with pytest.raises(DriverUnavailable):
        driver("synthetic_driver_that_is_not_installed")

    def unavailable(name):
        raise DriverUnavailable("missing")

    monkeypatch.setattr(postgresql, "driver", unavailable)
    monkeypatch.setenv("DATABASE_URL", "postgres://user:fixture@localhost/main")
    result = DatabaseDoctor(project(), permissions=Permissions(network=True)).check()
    assert result.findings[0].rule_id == "DB003"
