from __future__ import annotations

import sqlite3
from contextlib import closing

from devdoctor.adapters.base import Connection, DatabaseAdapter


class SQLiteAdapter(DatabaseAdapter):
    def probe(self, connection: Connection, timeout: float) -> str:
        if connection.path is None or not connection.path.is_file():
            raise FileNotFoundError("SQLite database is missing.")
        with closing(
            sqlite3.connect(
                connection.path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=timeout
            )
        ) as session:
            session.execute("PRAGMA schema_version").fetchone()
            return sqlite3.sqlite_version
