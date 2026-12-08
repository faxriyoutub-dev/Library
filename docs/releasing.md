# Contributing and releasing

Set up `python -m pip install -e ".[dev]"`, then run tests, Ruff, mypy, MkDocs and the distribution build. `python benchmarks/scan.py` generates a local project and measures scan time and peak traced allocations.

## Upload from Windows with Twine

Use the project virtual environment from the repository root. The first command checks the current wheel and source distribution and displays their SHA-256 digests. The next two commands publish to their selected registry.

```powershell
.\.venv\Scripts\python.exe scripts\verify_dist.py --check-upload
.\.venv\Scripts\python.exe scripts\verify_dist.py --upload testpypi
.\.venv\Scripts\python.exe scripts\verify_dist.py --upload pypi
```

Choose the matching registry's API token. For the first release under a new name, select **Entire account** when creating a manual upload token. Enter the token at Twine's hidden prompt. PyPI and TestPyPI use separate accounts and tokens. [PyPI API tokens](https://docs.pypi.org/publishing/publishing-to-pypi/) ? [TestPyPI guide](https://packaging.python.org/en/latest/guides/using-testpypi/)

After the production upload, install and verify the published version in a fresh virtual environment.

```powershell
python -m pip install devdoctor-toolkit==0.1.0
devdoctor --version
```

## Trusted Publishing

The original distribution name `devdoctor` is registered by another project. This checkout builds `devdoctor-toolkit`. PyPI and TestPyPI are separate registries.

1. After the GitHub repository exists, create environments named `testpypi` and `pypi`. Protect the production environment with required reviewers and restrict deployments to release tags.
2. Register the matching pending Trusted Publisher separately on TestPyPI and PyPI under the `devdoctor-toolkit` package name. Use the repository owner, repository name, workflow filename `release.yml` and the appropriate GitHub environment.
3. Build and verify locally. Use a matching version tag like `v0.1.0`. Dispatch `Publish package` on the tag with destination `testpypi`.
4. In a disposable environment, install dependencies from PyPI first, download only the DevDoctor wheel from TestPyPI, and smoke test the wheel. Prefer registry isolation to avoid mixing dependency sources.

```sh
python -m build
python -m twine check --strict dist/*
python scripts/verify_dist.py
python -m pip download --index-url https://test.pypi.org/simple/ --no-deps --only-binary :all: devdoctor-toolkit==0.1.0
python -m pip install ./devdoctor_toolkit-0.1.0-py3-none-any.whl
devdoctor --version
```

5. Dispatch the same tagged workflow with destination `pypi` after release approval. The publishing job exchanges its GitHub OIDC token for short-lived registry credentials.

Read [PyPI's new-project Trusted Publishing guide](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) and the [Python Packaging release workflow guide](https://packaging.python.org/en/latest/guides/publishing-package-distribution-releases-using-github-actions-ci-cd-workflows/).
