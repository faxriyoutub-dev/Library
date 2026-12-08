from __future__ import annotations

from urllib.parse import quote

from devdoctor.adapters.base import Connection, DatabaseAdapter, driver


class MongoDBAdapter(DatabaseAdapter):
    def probe(self, connection: Connection, timeout: float) -> str:
        pymongo = driver("pymongo")
        milliseconds = max(1, int(timeout * 1000))
        host = connection.host
        if ":" in host:
            host = f"[{host}]"
        if connection.port is not None:
            host = f"{host}:{connection.port}"
        uri = f"{connection.scheme}://{host}/{quote(connection.database, safe='')}"
        with pymongo.MongoClient(
            uri,
            username=connection.username,
            password=connection.password,
            tls=connection.tls,
            connectTimeoutMS=milliseconds,
            socketTimeoutMS=milliseconds,
            serverSelectionTimeoutMS=milliseconds,
            timeoutMS=milliseconds,
        ) as client:
            client.admin.command("ping")
            if connection.database:
                # MongoDB creates databases lazily. An empty first batch means the selected
                # logical database has no collections visible under these credentials.
                with client[connection.database].list_collections(nameOnly=True) as collections:
                    if next(collections, None) is None:
                        raise FileNotFoundError("MongoDB database has no visible collections.")
            return str(client.server_info().get("version", ""))
