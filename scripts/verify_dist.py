"""Verify release artifacts and optionally upload them with Twine."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

from devdoctor import __version__
from devdoctor.utils.safety import checksum

REPOSITORIES = {
    "testpypi": "https://test.pypi.org/legacy/",
    "pypi": "https://upload.pypi.org/legacy/",
}


def check_upload(wheel: Path, source: Path, destination: str | None) -> None:
    artifacts = [str(wheel), str(source)]
    twine = [sys.executable, "-m", "twine"]
    subprocess.run([*twine, "check", "--strict", *artifacts], check=True)
    for artifact in (wheel, source):
        print(f"{checksum(artifact)}  {artifact.name}", flush=True)
    if destination:
        subprocess.run(
            [
                *twine,
                "upload",
                "--repository-url",
                REPOSITORIES[destination],
                "--username",
                "__token__",
                *artifacts,
            ],
            check=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-tag", action="store_true", help="Verify the GitHub release tag.")
    mode.add_argument(
        "--check-upload", action="store_true", help="Check the two files designated for upload."
    )
    mode.add_argument(
        "--upload",
        choices=tuple(REPOSITORIES),
        help="Upload the checked files to the chosen registry.",
    )
    options = parser.parse_args()
    if options.check_tag:
        expected = f"refs/tags/v{__version__}"
        if os.environ.get("RELEASE_REF") != expected:
            raise SystemExit(f"Dispatch the release workflow from tag v{__version__}.")
        return
    dist = Path(__file__).resolve().parent.parent / "dist"
    wheels = list(dist.glob(f"devdoctor_toolkit-{__version__}-*.whl"))
    sources = list(dist.glob(f"devdoctor_toolkit-{__version__}.tar.gz"))
    if len(wheels) != 1 or len(sources) != 1:
        raise SystemExit("Expected one wheel and one source distribution.")
    if options.check_upload or options.upload:
        check_upload(wheels[0], sources[0], options.upload)
        return
    with tempfile.TemporaryDirectory(prefix="devdoctor-wheel-") as temporary:
        work = Path(temporary)
        project = work / "project"
        project.mkdir()
        venv.EnvBuilder(with_pip=True).create(work / "env")
        relative = "Scripts/python.exe" if sys.platform == "win32" else "bin/python"
        interpreter = str(work / "env" / relative)
        subprocess.run(
            [interpreter, "-m", "pip", "install", str(wheels[0])],
            cwd=work,
            check=True,
            timeout=180,
        )
        subprocess.run(
            [interpreter, "-m", "devdoctor", "init"],
            cwd=project,
            check=True,
            timeout=30,
        )
        completed = subprocess.run(
            [interpreter, "-m", "devdoctor", "report", "--format", "json"],
            cwd=project,
            check=True,
            timeout=30,
            capture_output=True,
        )
        report = json.loads(completed.stdout)
        if report["summary"]["ERROR"] or not (project / "devdoctor.toml").is_file():
            raise SystemExit("The installed wheel failed the diagnostic smoke test.")
    print(f"DevDoctor {__version__} wheel smoke test passed.")


if __name__ == "__main__":
    main()
