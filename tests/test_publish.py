import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from verifier.publish import BRANCH, prepare_report, publish_report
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
        self.git("init", "--bare", "--quiet", "-b", "reports", str(self.archive))
        self.archive_git("config", "user.name", "Test")
        self.archive_git("config", "user.email", "test")
        self.git("remote", "add", "origin", str(self.archive))

    def git(self, *args, content=None):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, text=True, input=content
        ).strip()

    def archive_git(self, *args, content=None):
        return self.git("--git-dir", str(self.archive), *args, content=content)

    def read(self, path):
        return self.archive_git("show", "reports:" + path)

    def git_api(self, method, resource, body):
        """Apply GitHub requests to a local archive, simulating only the signature."""
        git = self.archive_git
        if (method, resource) == ("POST", "trees"):
            if "base_tree" in body:
                self.assertEqual(body["base_tree"], git("rev-parse", "reports^{tree}"))
            git("read-tree", body.get("base_tree", "--empty"))
            for entry in body["tree"]:
                self.assertEqual(entry["type"], "blob")
                blob = git("hash-object", "-w", "--stdin", content=entry["content"])
                git(
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    entry["mode"],
                    blob,
                    entry["path"],
                )
            return {"sha": git("write-tree")}

        if (method, resource) == ("POST", "commits"):
            self.assertEqual(set(body), {"tree", "parents", "message"})
            parents = ["-p", body["parents"][0]] if body["parents"] else []
            sha = git("commit-tree", body["tree"], *parents, "-m", body["message"])
            return {"sha": sha, "verification": {"verified": True}}

        if (method, resource) == ("POST", "refs"):
            self.assertEqual(body["ref"], BRANCH)
            git("update-ref", BRANCH, body["sha"], "0" * 40)
        else:
            self.assertEqual((method, resource), ("PATCH", BRANCH))
            self.assertIs(body["force"], False)
            git("update-ref", BRANCH, body["sha"], body["sha"] + "^")

    def publish(self, data, run):
        publication = prepare_report(data, run, self.repo)
        with patch("verifier.publish.git_api", side_effect=self.git_api):
            publish_report(json.loads(json.dumps(publication)))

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

        self.assertEqual(self.archive_git("rev-list", "--count", BRANCH), "1")
        self.assertEqual(json.loads(self.read("2026/01/01/20-1/report.json")), report)
        self.assertEqual(report["stale_after"], "2026-01-03T00:00:00Z")
        self.assertIn(report["stale_after"], self.read("latest.md"))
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

    def test_prepare_does_not_write_to_github(self):
        report = self.data(1)

        with patch("verifier.publish.git_api") as api:
            publication = prepare_report(report, "21-1", self.repo)

        api.assert_not_called()
        self.assertIsNone(publication["parent"])
        self.assertIsNone(publication["base_tree"])
        self.assertEqual(json.loads(publication["files"]["latest.json"]), report)
        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_unverified_commit_cannot_create_or_update_the_branch(self):
        for day in (1, 2):
            publication = prepare_report(self.data(day), f"{day}-1", self.repo)
            for verification in ({"verified": False}, None, {}, {"verified": "false"}):
                with (
                    self.subTest(day=day, verification=verification),
                    patch("verifier.publish.git_api") as api,
                ):
                    api.side_effect = [
                        {"sha": "a" * 40},
                        {"sha": "b" * 40, "verification": verification},
                    ]
                    with self.assertRaisesRegex(RuntimeError, "signature"):
                        publish_report(publication)

                    self.assertEqual(api.call_count, 2)
            self.publish(self.data(day), f"{day}-1")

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

        self.assertEqual(self.archive_git("rev-list", "--count", BRANCH), "3")
        self.assertEqual(
            json.loads(self.read("2026/01/01/21-1/report.json")), self.data(1)
        )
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

        self.assertEqual(self.archive_git("rev-list", "--count", BRANCH), "1")
        self.assertEqual(json.loads(self.read("latest.json")), self.data(1))
