# DevDoctor

DevDoctor 0.1.0 is a typed Python library, CLI and extensible diagnostic framework for backend projects. It supports Python 3.10 and later. The CI matrix runs Python 3.10–3.15 on Windows, Linux and macOS. DevDoctor uses the `devdoctor-toolkit` distribution name, the `devdoctor` import and the `devdoctor` CLI.

## Quick start

```sh
python -m pip install .
devdoctor --version
devdoctor init
devdoctor scan --path .
devdoctor check security
devdoctor report --format json > report.json
```

```python
from devdoctor import DevDoctor

result = DevDoctor(path=".").scan()
print(result.summary())
```

| Module | What it checks |
| --- | --- |
| Environment | Dotenv syntax, required keys, duplicates, ports and production settings |
| Database | Connection, authentication errors, latency, server version and pool sizing |
| Security | Static Python and configuration rules, Git exposure, Bandit and optional public dependency audits |
| Dependencies | Installed versions, manifests, interpreter compatibility and opt-in public package comparisons |
| Logs | Streamed error and warning groups, traceback categories and statistics |
| API | Concurrent HTTP health checks, verified TLS, JSON schemas and local OpenAPI documents |
| Backup | Managed project and database archives, integrity, restore and retention |
| Query | SQL parsing, recorded plans, slow query and repeated-query heuristics |
| Files | Inventory, duplicates, checksums, links and potential cleanup candidates |

Scans are offline and read-only by default. Explicit permissions gate live network checks, optional tools, credential destinations and plugin loading. Restore, retention deletion and fixes require confirmation. Report output uses sanitized findings and checks report `SKIPPED` when their prerequisites are absent.

Read the [CLI reference](docs/cli.md), [configuration guide](docs/configuration.md), [module details](docs/modules.md), [plugin guide](docs/plugins.md) or [Uzbek README](README.uz.md). See [releasing](docs/releasing.md) for TestPyPI and Trusted Publishing setup.

[MIT License](LICENSE)
"# Library" 
