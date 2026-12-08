"""Measure an offline scan against a generated project."""

from __future__ import annotations

import argparse
import json
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path

from devdoctor import DevDoctor, ScanConfig


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=1000)
    parser.add_argument("--log-lines", type=int, default=50000)
    parser.add_argument("--runs", type=int, default=3)
    options = parser.parse_args()
    if not (
        1 <= options.files <= 20_000
        and 1 <= options.log_lines <= 1_000_000
        and 1 <= options.runs <= 20
    ):
        parser.error("Use 1–20000 files, 1–1000000 log lines, and 1–20 repetitions.")
    with tempfile.TemporaryDirectory(prefix="devdoctor-benchmark-") as folder:
        root = Path(folder)
        for index in range(options.files):
            (root / f"module_{index}.py").write_text(f"VALUE = {index}\n", encoding="utf-8")
        with (root / "sample.log").open("w", encoding="utf-8") as stream:
            for index in range(options.log_lines):
                stream.write(f"WARNING database timeout for request {index}\n")
        doctor = DevDoctor(root, config=ScanConfig(timeout=120, max_files=options.files + 1))
        timings = []
        tracemalloc.start()
        for _ in range(options.runs):
            started = time.perf_counter()
            result = doctor.scan()
            if result.summary()["ERROR"]:
                raise SystemExit("The benchmark encountered a diagnostic error.")
            timings.append(time.perf_counter() - started)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print(
            json.dumps(
                {
                    "runs": options.runs,
                    "project_files": options.files,
                    "log_lines": options.log_lines,
                    "median_seconds": round(statistics.median(timings), 3),
                    "peak_mib": round(peak / 1024**2, 2),
                }
            )
        )


if __name__ == "__main__":
    main()
