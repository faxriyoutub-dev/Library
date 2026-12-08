# Diagnostic modules

| Module | Inputs and behavior |
| --- | --- |
| Environment | Parses dotenv syntax without interpolation or exporting process variables. Compares against a local example and validates DEBUG, production flags, ports, database URL and SECRET_KEY. |
| Database | Uses read-only SQLite probes or optional PostgreSQL, MySQL, MariaDB, MongoDB and Redis adapters. Remote probes require networking. Server operations query health and version, with MongoDB also checking visible collections in a named database. Redis checks the selected logical index. Plain MongoDB accepts a single host. |
| Security | Uses AST and token patterns for credential assignments, unsafe calls, SQL string construction, CORS, hosts and debug. Checks potentially exposed Git files. Bandit and pip-audit are optional. Static findings require review. |
| Dependencies | Reads root PEP 508 requirements, nested local `-r` files and PEP 621 project dependencies. Compares declarations against installed metadata. Direct URLs, executable pip options, optional/dynamic groups and origins are marked as unverified where applicable. The unused-package check uses import evidence as a heuristic. |
| Logs | Streams UTF-8 lines with bounded memory and record length. Reports normalized groups and categories while omitting raw log text. |
| API | Runs configured checks concurrently. It counts availability for the run and measures response-header latency. Supports local JSON OpenAPI 3.0 and 3.1 with optional full offline spec validation and standalone JSON Schema response checks. TLS validation is enabled for HTTPS. Monitoring consists of repeatable snapshots for your scheduler. |
| Backup | Creates project ZIPs and database GZIP archives with SHA-256 manifests. History and retention are available through CLI and Python. Native PostgreSQL and MySQL backup/restore require their CLI tools, a configured database, network authorization and local tool permission. |
| Query | Analyzes parsed SQL and recorded PostgreSQL/MySQL JSON plans. Repeated-query, index and join recommendations are heuristics. The Django and SQLAlchemy methods accept already-captured query records. |
| Files | Groups equal-size files then hashes candidates, reports duplicate content, large/empty/temp files and broken links, and computes requested checksums. Potentially unused archived assets require human review. |

## Backup operations

Managed backups live in `.devdoctor/backups`. Project backups apply inventory exclusions and skip recognized credential filenames. Archives still contain project files or database contents, so protect the backup directory and copies via operating-system permissions. The SHA-256 manifest detects corruption. Authenticate trusted backup provenance separately before restoration.

Project and SQLite restore require new destinations. Native restore targets the configured database and can modify it. Test it against a disposable instance first. PostgreSQL uses a single restore transaction. MySQL statements can commit individually, so after an interrupted restore check the target before retrying.

## Query performance

Provide already generated plans as JSON. DevDoctor does not execute SQL or EXPLAIN. Django takes records with `sql` and `time` in seconds. SQLAlchemy samples take `sql` and `duration_ms` in milliseconds. Recommendations should be compared against measured production-like timings.
