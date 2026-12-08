# Security policy

Report product vulnerabilities privately through GitHub Security Advisories after the repository is published. Include the affected version, operating system, observed impact and a minimal sanitized example. Share no credentials, proprietary code, production dumps or identifying log data.

DevDoctor 0.1.x uses offline read-only scans by default. Telemetry is disabled and there is no telemetry client. Network checks need explicit permission. Third-party plugins run with the caller's privileges after being explicitly trusted. Read the permissions and backup details in [the security documentation](docs/troubleshooting.md).
