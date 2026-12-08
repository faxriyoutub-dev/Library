# Installation and quick start

Use a virtual environment for the backend project so dependency diagnostics inspect the intended interpreter.

```sh
python -m venv .venv
python -m pip install .
devdoctor --version
devdoctor init --path .
devdoctor scan --path .
```

Activate the environment first on Linux and macOS with `source .venv/bin/activate`. In PowerShell use `.\.venv\Scripts\Activate.ps1`. You can also call the environment's Python directly with `python -m devdoctor`.

Install optional integrations from the checkout using `python -m pip install ".[postgres,mysql,mongo,redis,audit,openapi]"`. MariaDB uses the MySQL extra. SQLite uses the standard library. PostgreSQL and MySQL backups use native client binaries from your system.

The distribution is named `devdoctor-toolkit`. The manual release process is documented in [publishing](releasing.md). Use `python -m pip install ./dist/<wheel-file>` to install a verified local artifact.
