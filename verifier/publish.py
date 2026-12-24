"""Prepare validated reports and publish GitHub-signed archive commits."""

import argparse
import json
import os
import re
import sys
from functools import partial
from pathlib import Path

from .git import git_api, git_output
from .report import render, validate

BRANCH = "refs/heads/reports"


def prepare_report(data, run, repo=Path(".")) -> dict | None:
    if not re.fullmatch(r"[0-9]+-[0-9]+", run):
        raise ValueError("Invalid run ID")

    git = partial(git_output, cwd=repo)
    report = validate(data, git("rev-parse", "HEAD"))
    files = render(report)
    date = report["observed_at"][:10].replace("-", "/")
    path = f"{date}/{run}"

    parent = None
    base_tree = None
    latest = None
    if git("ls-remote", "origin", BRANCH):
        git("fetch", "--quiet", "--depth=1", "origin", BRANCH)
        parent = git("rev-parse", "FETCH_HEAD")
        base_tree = git("rev-parse", "FETCH_HEAD^{tree}")
        paths = git("ls-tree", "-r", "--name-only", parent)
        for previous in paths.splitlines():
            if not previous.endswith(f"/{run}/report.json"):
                continue
            if git("show", f"{parent}:{previous}") != files["report.json"].strip():
                raise ValueError("Run already has a different report")
            return None

        latest = json.loads(git("show", f"{parent}:latest.json"))

    updates = {f"{path}/{name}": content for name, content in files.items()}
    if latest is None or report["observed_at"] > latest["observed_at"]:
        updates["latest.json"] = files["report.json"]
        updates["latest.md"] = (
            files["report.md"] + f"\n[Archived JSON]({path}/report.json)\n"
        )

    return {
        "message": f"Add verification report {run}",
        "parent": parent,
        "base_tree": base_tree,
        "files": updates,
    }


def publish_report(publication):
    if publication is None:
        return

    parent = publication["parent"]
    entries = [
        {"path": path, "mode": "100644", "type": "blob", "content": content}
        for path, content in publication["files"].items()
    ]
    tree_request = {"tree": entries}
    if parent:
        tree_request["base_tree"] = publication["base_tree"]
    tree = git_api("POST", "trees", tree_request)

    # Let GitHub supply the bot identity and sign the commit.
    commit = git_api(
        "POST",
        "commits",
        {
            "message": publication["message"],
            "tree": tree["sha"],
            "parents": [parent] if parent else [],
        },
    )
    verification = commit.get("verification") or {}
    if verification.get("verified") is not True:
        raise RuntimeError("GitHub did not verify the report commit signature")

    if parent:
        git_api("PATCH", BRANCH, {"sha": commit["sha"], "force": False})
    else:
        git_api("POST", "refs", {"ref": BRANCH, "sha": commit["sha"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "publish"])
    if parser.parse_args().command == "prepare":
        publication = prepare_report(
            json.loads(os.environ["OBSERVATION"]),
            f"{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}",
        )
        json.dump(publication, sys.stdout)
    else:
        publish_report(json.load(sys.stdin))
