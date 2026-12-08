# Configuration

Create `devdoctor.toml` with `devdoctor init`. Configuration paths are project-relative. Through the Python API, pass a `ScanConfig` to override the file. Permission flags are explicit on each invocation and cannot be enabled from a TOML file.

| Section | Keys |
| --- | --- |
| `scan` | `concurrency`, `timeout` in seconds, `max_files`, `max_input_bytes`, Git-style `exclude` patterns |
| `env` | `file`, `example`, `required` |
| `database` | `url_env`, `url`, `tls`, optional `pool` with `min_size`, `max_size`, `workers` and `server_limit` |
| `dependencies` | `outdated_packages` and `audit_packages` for explicitly selected public packages |
| `logs` | `paths`, otherwise discover `.log` files |
| `api` | `openapi` local JSON path and `endpoints` array with `url`, `method`, `expected_status`, `required_headers`, `max_ms`, `json`, `schema`, `bearer_env` |
| `query` | `paths`, SQL `dialect`, recorded JSON `plan`, `slow_ms` and `samples` |
| `files` | `large_bytes`, `hash_bytes` and explicit `checksums` paths |

```toml
[scan]
concurrency = 4
timeout = 10
exclude = ["generated/"]

[database]
url_env = "DATABASE_URL"

[database.pool]
min_size = 0
max_size = 10
workers = 4
server_limit = 80

[[api.endpoints]]
url = "https://api.example.org/health"
expected_status = [200]
json = true
schema = { type = "object", required = ["status"] }
```

Set database credentials in the configured process environment variable or a local dotenv file. The effective URL is read from the process environment, the explicit database URL, or the configured dotenv file in that order. For SQLite, a URL such as `sqlite:///data/app.sqlite` points inside the project. SQL database network schemes default to certificate verification. The public dependency comparisons send only explicitly selected package names and, when auditing, installed version pins.
