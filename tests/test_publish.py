import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from verifier.publish import BRANCH, prepare_report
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

    def publish(self, data, run):
        commit = prepare_report(data, run, self.repo)
        if commit:
            self.git("push", "--quiet", "origin", f"{commit}:{BRANCH}")

    def data(self, day, *, models=MODELS, rows=None):
        start = datetime(2026, 1, day, 23, tzinfo=UTC)
        if rows is None:
            rows = [
                result(t, ["verified"], cpu_tees=["tdx"]) for t in [GATEWAY, *models]
            ]
        return observation(start, self.revision, models.copy(), rows)

    def test_first_run_and_retry(self):
        report = self.data(1)
        self.publish(report, "20-1")
        self.publish(report, "20-1")

        self.assertEqual(self.git("rev-list", "--count", "origin/reports"), "1")
        self.assertEqual(json.loads(self.read("2026/01/01/20-1/report.json")), report)
        self.assertIn("2026-01-02T01:00:00Z", self.read("latest.md"))
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.revision)

        with self.assertRaises(ValueError):
            self.publish(self.data(2), "20-1")

    def test_latest_report_includes_unsuccessful_checks(self):
        self.publish(self.data(1), "20-1")
        rows = [
            result(GATEWAY, ["rejected"]),
            result(MODELS[0], [], "no_reports"),
            result(
                MODELS[1],
                ["verified", "timeout", "timeout"],
                cpu_tees=["sev-snp", None, None],
            ),
        ]
        report = self.data(2, rows=rows)

        self.publish(report, "21-1")

        self.assertEqual(json.loads(self.read("latest.json")), report)
        self.assertEqual(report["summary"]["status"], "Fail")
        self.assertEqual(report["summary"]["failed_checks"], 1)
        self.assertEqual(report["summary"]["inconclusive_checks"], 3)
        self.assertEqual(report["summary"]["reports_returned"], 4)
        self.assertIn("❌ Fail", self.read("latest.md"))
        self.assertIn("Verification timed out ×2", self.read("latest.md"))
        self.assertIn("⚠️ Inconclusive", self.read("2026/01/02/21-1/report.md"))

    def test_catalog_must_match_the_complete_target_list(self):
        for models in [[], MODELS[:1], MODELS[::-1], [MODELS[0]] * 2, [GATEWAY]]:
            report = self.data(1)
            report["catalog"]["models"] = models

            with self.subTest(models=models), self.assertRaises(ValueError):
                self.publish(report, "20-1")

        report = self.data(1)
        report["targets"].pop()
        with self.assertRaises(ValueError):
            self.publish(report, "20-1")

        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_new_catalog_can_replace_previous_models(self):
        self.publish(self.data(1), "20-1")
        report = self.data(2, models=["test/new"])

        self.publish(report, "21-1")

        self.assertEqual(json.loads(self.read("latest.json")), report)
        self.assertIn("test/new", self.read("latest.md"))
        self.assertNotIn(MODELS[0], self.read("latest.md"))

    def test_wrong_revision_cannot_create_the_archive(self):
        report = self.data(1)
        report["revision"] = "0" * 40
        with self.assertRaises(ValueError):
            self.publish(report, "21-1")

        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_prepare_only_builds_a_commit(self):
        report = self.data(1)

        commit = prepare_report(report, "21-1", self.repo)

        self.assertEqual(json.loads(self.git("show", f"{commit}:latest.json")), report)
        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_invalid_summary_and_hardware_are_rejected_before_publication(self):
        report = self.data(1)
        report["summary"]["reports_verified"] += 1
        with self.assertRaises(ValueError):
            self.publish(report, "21-1")

        for index, key, value in [
            (0, "cpu_tee", "sev-snp"),
            (0, "tls_binding", "unknown"),
            (1, "cpu_tee", "unknown"),
            (1, "gpu", "unknown"),
            (1, "extra", "unexpected"),
        ]:
            report = self.data(1)
            report["targets"][index]["hardware"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.publish(report, "21-1")

        for hardware in [[], [None], [None, None]]:
            report = self.data(1)
            report["targets"][1]["hardware"] = hardware
            with self.subTest(hardware=hardware), self.assertRaises(ValueError):
                self.publish(report, "21-1")

        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_rejected_report_cannot_claim_verified_hardware(self):
        with self.assertRaises(ValueError):
            result(MODELS[0], ["rejected"], cpu_tees=["tdx"])

    def test_late_result_only_adds_to_archive(self):
        self.publish(self.data(1), "21-1")
        self.publish(self.data(3), "23-1")
        self.publish(self.data(2), "22-1")

        self.assertIn("2026-01-02T23:00:00Z", self.read("2026/01/02/22-1/report.md"))
        self.assertIn("2026/01/03/23-1", self.read("latest.md"))
        self.assertEqual(json.loads(self.read("latest.json")), self.data(3))

    def test_unexpected_data_never_reaches_archive(self):
        self.publish(self.data(1), "24-1")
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
                self.publish(report, "25-1")

        self.assertEqual(self.git("rev-list", "--count", "origin/reports"), "1")
        self.assertEqual(json.loads(self.read("latest.json")), self.data(1))
