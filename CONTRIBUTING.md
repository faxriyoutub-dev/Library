# Contributing

Create a virtual environment and install the project with its development extras.

```sh
python -m pip install -e ".[dev]"
pre-commit install
pytest --cov=devdoctor
ruff check .
ruff format --check .
mypy src/
python -m build
mkdocs build --strict
```

Add regression tests for new rules and error paths. Keep tests offline and use local servers, temporary files or injected drivers. Use stable rule IDs and project-relative paths. Put sensitive handling in tests with inert values. Document new public options and maintain Python 3.10 compatibility. Review [release setup](docs/releasing.md) if packaging changes.
