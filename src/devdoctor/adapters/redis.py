from __future__ import annotations

from devdoctor.adapters.base import Connection, DatabaseAdapter, driver


class RedisAdapter(DatabaseAdapter):
    def probe(self, connection: Connection, timeout: float) -> str:
        redis = driver("redis")
        with redis.Redis(
            host=connection.host,
            port=connection.port or 6379,
            db=int(connection.database or 0),
            username=connection.username,
            password=connection.password,
            ssl=connection.tls,
            ssl_check_hostname=connection.tls,
            socket_timeout=timeout,
            socket_connect_timeout=timeout,
        ) as session:
            session.ping()
            return str(session.info("server").get("redis_version", ""))
