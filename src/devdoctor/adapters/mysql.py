from __future__ import annotations

import ssl
from contextlib import closing

from devdoctor.adapters.base import Connection, DatabaseAdapter, driver


class MySQLAdapter(DatabaseAdapter):
    def probe(self, connection: Connection, timeout: float) -> str:
        pymysql = driver("pymysql")
        with (
            closing(
                pymysql.connect(
                    host=connection.host,
                    port=connection.port or 3306,
                    database=connection.database,
                    user=connection.username,
                    password=connection.password or "",
                    connect_timeout=timeout,
                    read_timeout=timeout,
                    write_timeout=timeout,
                    ssl=ssl.create_default_context() if connection.tls else None,
                    ssl_disabled=not connection.tls,
                    autocommit=True,
                )
            ) as session,
            session.cursor() as cursor,
        ):
            cursor.execute("SELECT VERSION()")
            return str(cursor.fetchone()[0])
