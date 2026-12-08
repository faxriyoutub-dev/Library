from devdoctor.adapters.mysql import MySQLAdapter


class MariaDBAdapter(MySQLAdapter):
    """Probe MariaDB via its MySQL-compatible wire protocol."""
