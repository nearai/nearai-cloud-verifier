import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from verifier.publish import publish
from verifier.report import TARGETS, observation, result


class PublicationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = root / "source"
        self.repo.mkdir()
        self.archive = root / "archive"
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test")
        self.git("config", "commit.gpgSign", "false")
        self.git("commit", "--quiet", "--allow-empty", "-m", "Source")
        self.revision = self.git("rev-parse", "HEAD")
        self.git("init", "--bare", "--quiet", str(self.archive))
        self.git("remote", "add", "origin", str(self.archive))

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def read(self, path):
        return self.git("--git-dir", str(self.archive), "show", "reports:" + path)

    def data(self, day):
        start = datetime(2026, 1, day, 23, tzinfo=UTC)
        return observation(
            start, self.revision, [result(t, ["verified"]) for t in TARGETS]
        )

    def test_first_run_and_retry(self):
        report = self.data(1)
        publish(report, "20-1", self.repo)
        publish(report, "20-1", self.repo)

        self.assertEqual(self.git("rev-list", "--count", "origin/reports"), "1")
        self.assertEqual(json.loads(self.read("2026/01/01/20-1/report.json")), report)
        self.assertIn("2026-01-02T01:00:00Z", self.read("latest.md"))
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.revision)

        with self.assertRaises(ValueError):
            publish(self.data(2), "20-1", self.repo)

    def test_latest_report_includes_unsuccessful_checks(self):
        publish(self.data(1), "20-1", self.repo)
        report = self.data(2)
        report["targets"][0] = result(TARGETS[0], ["rejected"])
        report["targets"][1] = result(TARGETS[1], [], "no_reports")

        publish(report, "21-1", self.repo)

        self.assertEqual(json.loads(self.read("latest.json")), report)
        self.assertIn("| Fail |", self.read("latest.md"))
        self.assertIn("| Inconclusive |", self.read("2026/01/02/21-1/report.md"))

    def test_wrong_revision_cannot_create_the_archive(self):
        report = self.data(1)
        report["revision"] = "0" * 40
        with self.assertRaises(ValueError):
            publish(report, "21-1", self.repo)

        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_late_result_only_adds_to_archive(self):
        publish(self.data(1), "21-1", self.repo)
        publish(self.data(3), "23-1", self.repo)
        publish(self.data(2), "22-1", self.repo)

        self.assertIn("2026-01-02T23:00:00Z", self.read("2026/01/02/22-1/report.md"))
        self.assertIn("2026/01/03/23-1", self.read("latest.md"))
        self.assertEqual(json.loads(self.read("latest.json")), self.data(3))

    def test_unexpected_data_never_reaches_archive(self):
        publish(self.data(1), "24-1", self.repo)
        for key, value in [
            ("extra", "unexpected"),
            ("passed", 10),
            ("reports", ["unexpected"]),
            ("target", "unexpected"),
            ("status", "Fail"),
        ]:
            report = self.data(2)
            report["targets"][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                publish(report, "25-1", self.repo)

        self.assertEqual(self.git("rev-list", "--count", "origin/reports"), "1")
        self.assertEqual(json.loads(self.read("latest.json")), self.data(1))
