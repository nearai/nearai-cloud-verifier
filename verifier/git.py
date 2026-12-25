"""Git and GitHub commands for the verifier and report archive."""

import json
import os
import shutil
import subprocess
from pathlib import Path


def _output(command, *args, cwd=None, content=None):
    executable = shutil.which(command)
    if not executable or not Path(executable).is_absolute():
        raise RuntimeError(f"{command} must be available on an absolute PATH entry")

    return subprocess.check_output(
        [executable, *args],
        cwd=cwd,
        text=True,
        input=content,
        shell=False,
    ).strip()


def git_output(*args, cwd=None):
    return _output("git", *args, cwd=cwd)


def git_api(method, resource, body):
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/git/{resource}"
    response = _output(
        "gh",
        "api",
        "--method",
        method,
        endpoint,
        "--input",
        "-",
        content=json.dumps(body),
    )
    return json.loads(response)
