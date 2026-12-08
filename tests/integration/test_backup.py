import hashlib
import json
import sqlite3
import zipfile
from contextlib import closing

import pytest

from devdoctor import BackupDoctor, DevDoctor, Status
from devdoctor.core.exceptions import OperationError


def test_project_backup_restore_and_retention(project):
    root = project(
        **{
            "nested/code.py": "print('hi')\n",
            ".env": "password=private-data",
            ".gitignore": "ignored/\n",
            "ignored/file": "excluded",
        }
    )
    doctor = BackupDoctor(root)
    assert not doctor.history()
    assert doctor.check().findings[0].status == Status.SKIPPED
    first = doctor.create()
    assert doctor.verify(first.id) == first
    assert doctor.history() == [first]
    assert DevDoctor(root).scan("backup").findings[0].status == Status.PASS
    with pytest.raises(OperationError, match="confirmation"):
        doctor.restore(first.id, "restored")
    doctor.restore(first.id, "restored", confirm=True)
    assert (root / "restored/nested/code.py").read_text().strip() == "print('hi')"
    assert not (root / "restored/.env").exists()
    assert not (root / "restored/ignored").exists()
    with pytest.raises(OperationError, match="new target"):
        doctor.restore(first.id, "restored", confirm=True)
    assert doctor.prune(0) == [first.id]
    assert doctor.history()
    assert doctor.prune(0, confirm=True) == [first.id]
    assert not doctor.history()
    with pytest.raises(OperationError, match="nonnegative"):
        doctor.prune(-1)


def test_sqlite_backup_restores_snapshot(tmp_path):
    database = tmp_path / "source.db"
    with closing(sqlite3.connect(database)) as session:
        session.execute("create table example (v integer)")
        session.execute("insert into example values (7)")
        session.commit()
    doctor = BackupDoctor(tmp_path)
    record = doctor.create("sqlite", source="source.db")
    assert doctor.verify(record.id).sha256 == record.sha256
    with closing(sqlite3.connect(database)) as session:
        session.execute("update example set v=9")
        session.commit()
    doctor.restore(record.id, "restored.db", confirm=True)
    with closing(sqlite3.connect(tmp_path / "restored.db")) as session:
        assert session.execute("select v from example").fetchone() == (7,)


def test_backup_integrity_and_zip_slip(tmp_path):
    doctor = BackupDoctor(tmp_path)
    record = doctor.create()
    folder = tmp_path / ".devdoctor" / "backups" / record.id
    archive = folder / "project.zip"
    archive.write_bytes(archive.read_bytes() + b"corruption")
    with pytest.raises(OperationError, match="checksum"):
        doctor.verify(record.id)
    assert doctor.check().findings[0].status == Status.FAIL
    with zipfile.ZipFile(archive, "w") as malicious:
        malicious.writestr("../outside", "escape")
    manifest = folder / "manifest.json"
    values = json.loads(manifest.read_text())
    values.update(
        sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), size=archive.stat().st_size
    )
    manifest.write_text(json.dumps(values))
    with pytest.raises(OperationError, match="Unsafe"):
        doctor.restore(record.id, "restored", confirm=True)
    assert not (tmp_path / "outside").exists()


def test_native_backup_permissions_and_invalid_inputs(tmp_path):
    doctor = BackupDoctor(tmp_path)
    with pytest.raises(OperationError, match="permissions"):
        doctor.create("postgresql")
    with pytest.raises(OperationError, match="Unknown"):
        doctor.create("unknown")
    with pytest.raises(OperationError, match="relative"):
        doctor.create("sqlite")
    with pytest.raises(OperationError, match="identifier"):
        doctor.verify("../")
    assert not doctor.history()
