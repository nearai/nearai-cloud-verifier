import argparse
import asyncio
from contextlib import nullcontext
from pathlib import Path

from .collect import collect
from .git import git_output
from .report import render


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate local verification reports")
    parser.add_argument("command", choices=["run"])
    parser.add_argument("--output", type=Path, default=Path("out"))
    parser.add_argument(
        "--diagnostics",
        action="store_true",
        help="Write per-attempt timings and outcomes to diagnostics.log",
    )
    args = parser.parse_args()

    revision = git_output("rev-parse", "HEAD")
    args.output.mkdir(parents=True, exist_ok=True)
    path = args.output / "diagnostics.log"
    log = path.open("w", encoding="utf-8") if args.diagnostics else nullcontext()
    with log as stream:
        report = asyncio.run(collect(revision, diagnostics=stream))

    for name, content in render(report).items():
        (args.output / name).write_text(content, encoding="utf-8")

    return 0 if report["summary"]["status"] == "Pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
