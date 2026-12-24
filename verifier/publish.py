"""Build a validated archive commit using only Git and Python."""

import json
import os
import re
import tempfile
from functools import partial
from pathlib import Path

from .git import git_output
from .report import render, validate

BRANCH = "refs/heads/reports"


def prepare_report(data, run, repo=Path(".")) -> str | None:
    if not re.fullmatch(r"[0-9]+-[0-9]+", run):
        raise ValueError("Invalid run ID")

    # An isolated index lets us append to the archive without checking out its files.
    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(directory) / "index"))

        git = partial(git_output, cwd=repo, env=env)

        def add(path, content):
            blob = git("hash-object", "-w", "--stdin", content=content)
            git("update-index", "--add", "--cacheinfo", "100644", blob, path)

        report = validate(data, git("rev-parse", "HEAD"))
        files = render(report)
        date = report["observed_at"][:10].replace("-", "/")
        path = f"{date}/{run}"

        parents = []
        if git("ls-remote", "origin", BRANCH):
            git("fetch", "--quiet", "--depth=1", "origin", BRANCH)
            tip = git("rev-parse", "FETCH_HEAD")
            parents = ["-p", tip]
            git("read-tree", tip)

            previous = git("ls-files", "--", f"*/{run}/report.json")
            if previous:
                if git("show", f"{tip}:{previous}") != files["report.json"].strip():
                    raise ValueError("Run already has a different report")
                return None

            latest = json.loads(git("show", f"{tip}:latest.json"))
        else:
            latest = None

        for name, content in files.items():
            add(f"{path}/{name}", content)
        if latest is None or report["observed_at"] > latest["observed_at"]:
            add("latest.json", files["report.json"])
            add(
                "latest.md",
                files["report.md"] + f"\n[Archived JSON]({path}/report.json)\n",
            )

        tree = git("write-tree")
        return git(
            "commit-tree", tree, *parents, "-m", f"Add verification report {run}"
        )


if __name__ == "__main__":
    commit = prepare_report(
        json.loads(os.environ["OBSERVATION"]),
        f"{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}",
    )
    if commit:
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError("Invalid report commit")
        print(f"commit={commit}")
