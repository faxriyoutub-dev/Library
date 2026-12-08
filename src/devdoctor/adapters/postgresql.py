from __future__ import annotations

import math

from devdoctor.adapters.base import Connection, DatabaseAdapter, driver


class PostgreSQLAdapter(DatabaseAdapter):
    def probe(self, connection: Connection, timeout: float) -> str:
        psycopg = driver("psycopg")
        with psycopg.connect(
            host=connection.host,
            port=connection.port,
            dbname=connection.database,
            user=connection.username,
            password=connection.password,
            connect_timeout=max(2, math.ceil(timeout)),
            sslmode="verify-full" if connection.tls else "disable",
            options=f"-c statement_timeout={max(1, int(timeout * 1000))}",
        ) as session:
            return str(session.execute("SHOW server_version").fetchone()[0])
