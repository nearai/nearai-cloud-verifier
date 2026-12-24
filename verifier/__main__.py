import argparse
import asyncio
import subprocess
from pathlib import Path

from .collect import collect
from .report import render


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate local verification reports")
    parser.add_argument("command", choices=["run"])
    parser.add_argument("--output", type=Path, default=Path("out"))
    args = parser.parse_args()

    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = asyncio.run(collect(revision))
    args.output.mkdir(parents=True, exist_ok=True)
    for name, content in render(report).items():
        (args.output / name).write_text(content, encoding="utf-8")

    if report["catalog"]["error"]:
        return 1
    return 0 if all(row["status"] == "Pass" for row in report["targets"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
