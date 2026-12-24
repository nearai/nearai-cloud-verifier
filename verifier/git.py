"""Run Git commands for the verifier and report archive."""

import shutil
import subprocess
from pathlib import Path


def git_output(*args, cwd=None, env=None, content=None):
    executable = shutil.which("git")
    if not executable or not Path(executable).is_absolute():
        raise RuntimeError("Git must be available on an absolute PATH entry")

    return subprocess.check_output(
        [executable, *args],
        cwd=cwd,
        env=env,
        text=True,
        input=content,
        shell=False,
    ).strip()
