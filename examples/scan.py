"""Run via python examples/scan.py after installing DevDoctor."""

import asyncio
from pathlib import Path

from devdoctor import DevDoctor, QueryDoctor


async def main() -> None:
    result = await DevDoctor(Path.cwd()).scan_async()
    print(result.summary())
    for finding in QueryDoctor().analyze_sql("SELECT * FROM orders"):
        print(finding.title, finding.recommendation)


if __name__ == "__main__":
    asyncio.run(main())
