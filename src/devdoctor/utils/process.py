from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from threading import Thread

from devdoctor.core.exceptions import OperationError


def executable(name: str, excluded: Path) -> str | None:
    for item in os.get_exec_path():
        path = Path(item)
        if not path.is_absolute() or path.resolve().is_relative_to(excluded):
            continue
        candidate = shutil.which(str(path / name))
        if candidate is None:
            continue
        executable_path = Path(candidate).resolve()
        if (
            executable_path.is_file()
            and not executable_path.is_relative_to(excluded)
            and executable_path.suffix.lower() not in {".cmd", ".bat"}
        ):
            return str(executable_path)
    return None


def capture(
    args: list[str],
    timeout: float,
    limit: int,
    *,
    allowed: tuple[int, ...] = (0,),
    env: dict[str, str] | None = None,
) -> bytes:
    with (
        tempfile.TemporaryDirectory(prefix="devdoctor-") as directory,
        subprocess.Popen(
            args,
            cwd=directory,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as child,
    ):
        output = child.stdout
        if output is None:
            raise OperationError("External tool output is unavailable.")
        result = bytearray()
        errors = []

        def collect() -> None:
            try:
                while block := output.read(min(65536, limit - len(result) + 1)):
                    result.extend(block)
                    if len(result) > limit:
                        child.kill()
                        break
            except OSError as exc:
                errors.append(exc)

        reader = Thread(target=collect, daemon=True)
        reader.start()
        try:
            return_code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise TimeoutError("External tool timed out.") from None
        finally:
            reader.join(timeout=1)
        if reader.is_alive() or errors or len(result) > limit:
            raise OperationError("External tool output could not be collected within its limits.")
        if return_code not in allowed:
            raise OperationError("External tool did not complete successfully.")
        return bytes(result)
