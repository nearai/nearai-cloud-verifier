import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from verifier.publish import publish
from verifier.report import GATEWAY, observation, result

MODELS = ["test/alpha", "test/beta"]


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
        rows = [result(t, ["verified"]) for t in [GATEWAY, *MODELS]]
        return observation(start, self.revision, MODELS.copy(), rows)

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
        report["targets"][0] = result(GATEWAY, ["rejected"])
        report["targets"][1] = result(MODELS[0], [], "no_reports")

        publish(report, "21-1", self.repo)

        self.assertEqual(json.loads(self.read("latest.json")), report)
        self.assertIn("| Fail |", self.read("latest.md"))
        self.assertIn("| Inconclusive |", self.read("2026/01/02/21-1/report.md"))

    def test_catalog_must_match_the_complete_target_list(self):
        for models in [[], MODELS[:1], MODELS[::-1], [MODELS[0]] * 2, [GATEWAY]]:
            report = self.data(1)
            report["catalog"]["models"] = models

            with self.subTest(models=models), self.assertRaises(ValueError):
                publish(report, "20-1", self.repo)

        report = self.data(1)
        report["targets"].pop()
        with self.assertRaises(ValueError):
            publish(report, "20-1", self.repo)

        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_new_catalog_can_replace_previous_models(self):
        publish(self.data(1), "20-1", self.repo)
        report = self.data(2)
        report["catalog"]["models"] = ["test/new"]
        report["targets"] = [report["targets"][0], result("test/new", ["verified"])]

        publish(report, "21-1", self.repo)

        self.assertEqual(json.loads(self.read("latest.json")), report)
        self.assertIn("test/new", self.read("latest.md"))
        self.assertNotIn(MODELS[0], self.read("latest.md"))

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
