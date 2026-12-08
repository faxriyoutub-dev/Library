import json
from subprocess import CompletedProcess

import pytest

from devdoctor import BackupDoctor, Permissions
from devdoctor.core.exceptions import OperationError
from devdoctor.modules import backup


@pytest.mark.parametrize(
    ("kind", "url", "dump", "load"),
    [
        (
            "postgresql",
            "postgresql://user:fake-password@localhost/example",
            "pg_dump",
            "pg_restore",
        ),
        ("mysql", "mysql://user:fake-password@localhost/example", "mysqldump", "mysql"),
    ],
)
def test_native_backup_roundtrip_uses_fixed_args_and_verified_bytes(
    tmp_path, monkeypatch, kind, url, dump, load
):
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setattr(backup, "executable", lambda name, root: name)
    called = []

    def process(args, *, env, stdin, stdout, **kwargs):
        assert "fake-password" not in repr(args)
        assert env.get("PGPASSWORD" if kind == "postgresql" else "MYSQL_PWD") == "fake-password"
        assert "shell" not in kwargs or kwargs["shell"] is False
        called.append(args[0])
        if args[0] == dump:
            stdout.write(b"synthetic native backup contents")
        else:
            assert stdin.read() == b"synthetic native backup contents"
        return CompletedProcess(args, 0)

    monkeypatch.setattr(backup.subprocess, "run", process)
    doctor = BackupDoctor(tmp_path, permissions=Permissions(network=True, local_tools=True))
    record = doctor.create(kind)
    assert doctor.verify(record.id).kind == kind
    with pytest.raises(OperationError, match="configured database"):
        doctor.restore(record.id, "unnecessary-path", confirm=True)
    doctor.restore(record.id, confirm=True)
    assert called == [dump, load]
    assert "fake-password" not in json.dumps([item.__dict__ for item in doctor.history()])


def test_failed_native_backup_leaves_no_history(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "mysql://user:fixture@localhost/example")
    doctor = BackupDoctor(tmp_path, permissions=Permissions(network=True, local_tools=True))
    with pytest.raises(OperationError, match="match"):
        doctor.create("postgresql")
    monkeypatch.setattr(backup, "executable", lambda *args: None)
    with pytest.raises(OperationError, match="unavailable"):
        doctor.create("mysql")
    monkeypatch.setattr(backup, "executable", lambda *args: "mysqldump")
    monkeypatch.setattr(backup.subprocess, "run", lambda args, **kwargs: CompletedProcess(args, 1))
    with pytest.raises(OperationError, match="returned an error"):
        doctor.create("mysql")
    assert not doctor.history()


def test_retention_does_not_delete_unconfirmed_plan(tmp_path):
    doctor = BackupDoctor(tmp_path)
    recent = doctor.create()
    with pytest.raises(OperationError, match="history changed"):
        doctor.prune(0, confirm=True, expected=[])
    assert doctor.history() == [recent]
