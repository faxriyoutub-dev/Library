# Command line

| Command | Purpose |
| --- | --- |
| `devdoctor --help`, `devdoctor --version` | Help and version |
| `devdoctor init --path .` | Create starter `devdoctor.toml`, failing if it exists |
| `devdoctor scan --path .`, `devdoctor check all` | Run all diagnostics |
| `devdoctor check <module>` | Run `env`, `database`, `security`, `dependencies`, `logs`, `api`, `backup`, `query` or `files` |
| `devdoctor report --format json` | Scan and export `terminal`, `json`, `html`, `markdown` or `sarif` |
| `devdoctor report --module security --format sarif` | Export a focused scan |
| `devdoctor fix --dry-run`, `devdoctor fix --apply` | Preview a safe ignore edit and optionally confirm |
| `devdoctor plugins list` | List discovered entry points |
| `devdoctor config`, `devdoctor doctor` | Inspect effective limits, runtime and optional tools |
| `devdoctor backup create --kind project` | Create a managed ZIP archive |
| `devdoctor backup create --kind sqlite --source data.sqlite` | Snapshot a local database |
| `devdoctor backup history`, `devdoctor backup verify ID` | Inspect backup records and integrity |
| `devdoctor backup restore ID --destination recovered` | Restore to a new local path after confirmation |
| `devdoctor backup prune 5 --apply` | Keep the five newest backups after reviewing the plan |

`scan`, `check` and `report` accept `--allow-network`, `--allow-tools`, `--allow-unsafe-http`, repeatable `--credential-origin` and repeatable `--trust-plugin`. For JSON and SARIF automation, keep standard output separate from standard error.

Exit code `0` indicates that the CLI command completed. Add `--strict` to return `1` for findings with status WARNING, FAIL or ERROR. Invalid configuration and operation errors use `2`. A declined confirmation aborts the command. Review SKIPPED findings when interpreting coverage.
