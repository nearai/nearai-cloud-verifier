import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from nearai_inference_sdk import VerificationError, VerificationFailure


def run_with_mock_sdk():
    """Run the real module entry point in the child process without network calls."""
    code = sys.argv.pop(1)
    client = AsyncMock()
    client.fetch_gateway_attestation.return_value = SimpleNamespace(
        attestation=object(), client_binding=object()
    )
    client.fetch_model_attestations.return_value = SimpleNamespace(
        attestations=[SimpleNamespace(reported_model_name=None)],
        client_binding=object(),
    )

    with (
        patch("verifier.collect.AttestationClient", return_value=client),
        patch(
            "verifier.collect.discover_models", return_value=["test/model"]
        ) as models,
        patch("verifier.collect.verify_gateway_attestation") as gateway,
        patch("verifier.collect.verify_model_attestation") as model,
    ):
        gateway.return_value.tls_binding.kind = "attested"
        model.return_value.gpu_evidence = "verified"
        model.return_value.deployment.runtime_measurements.snp_launch_measurement = None
        if code == "no_models":
            models.return_value = []
        elif code == "no_reports":
            client.fetch_model_attestations.return_value.attestations = []
        elif code == "timeout":
            model.side_effect = TimeoutError()
        elif code:
            gateway.side_effect = VerificationError(VerificationFailure(code=code))

        runpy.run_module("verifier", run_name="__main__")


class VerifierCliTests(unittest.TestCase):
    def test_exit_status_and_reports(self):
        command = [
            sys.executable,
            "-c",
            "from tests.test_cli import run_with_mock_sdk; run_with_mock_sdk()",
        ]
        for code, status, expected in [
            ("", "Pass", 0),
            ("quote.verification_failed", "Fail", 1),
            ("policy.tcb_status_not_allowed", "Fail", 1),
            ("policy.debug_enabled", "Fail", 1),
            ("binding.spki_fingerprint_mismatch", "Fail", 1),
            ("no_reports", "Inconclusive", 1),
            ("no_models", "Inconclusive", 1),
            ("timeout", "Inconclusive", 1),
        ]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                options = ["--diagnostics"] if code in ("", "timeout") else []
                proc = subprocess.run(
                    [*command, code, "run", "--output", directory, *options],
                    check=False,
                    capture_output=True,
                    text=True,
                )

                self.assertEqual(proc.returncode, expected, proc.stderr)
                output = Path(directory)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["summary"]["status"], status)
                self.assertIn(f" {status}**", (output / "report.md").read_text())
                log = output / "diagnostics.log"
                if options:
                    events = [
                        dict(field.split("=", 1) for field in line.split())
                        for line in log.read_text().splitlines()
                    ]
                    check = next(
                        event
                        for event in events
                        if event["target"] == "test/model"
                        and event["stage"] == "verify"
                    )
                    self.assertEqual(check["outcome"], code or "verified")
                    if code == "timeout":
                        self.assertEqual(check["source"], "sdk")
                    self.assertNotIn("elapsed_ms", json.dumps(report))
                    self.assertNotIn("elapsed_ms", (output / "report.md").read_text())
                else:
                    self.assertFalse(log.exists())

                if code == "no_models":
                    self.assertEqual(report["catalog"]["error"], code)
                    self.assertIn("Inconclusive", (output / "report.md").read_text())
                    continue
                self.assertIn(status, [row["status"] for row in report["targets"]])
                self.assertIn(f" {status} |", (output / "report.md").read_text())
