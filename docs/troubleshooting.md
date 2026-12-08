# Security and troubleshooting

Run diagnostic checks only on systems and repositories you are authorized to inspect. DevDoctor starts in offline, read-only mode. No telemetry client is present. Review project configuration before enabling networking, local tools or installed plugins.

| Symptom | What to check |
| --- | --- |
| Command missing | Activate the target virtual environment or use `python -m devdoctor` there. |
| Check marked SKIPPED | Review the finding for absent inputs, permission requirements, optional extras or unsupported formats. |
| Invalid configuration | Check the module table and use existing paths within the project. |
| Database connection failure | Verify the driver, host and port, intended database, authentication and TLS trust. |
| API check reports TLS failure | Check endpoint hostname and certificate chain. A bearer token requires an approved exact HTTPS origin. |
| Security audit skipped | Install the audit extra, allow local tools and networking, and list reviewed public distribution names. |
| Incomplete inventory or timeout | Adjust limits. Blocking local I/O and trusted plugins must cooperate with time budgets, and some drivers have their own timeout granularity. |

Reports sanitize findings. Built-in checks generally report metadata and categories without raw source, log lines, credentials or response bodies. Keep report files private because filenames, package names and diagnostic metadata can still reveal project information.

A trusted plugin runs in the same process. Treat its installation and execution as you would any other trusted Python dependency. Backup archives can contain application data and require protected storage and trusted provenance.
