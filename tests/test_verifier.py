import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from nearai_inference_sdk import (
    ApiError,
    ApiFailure,
    VerificationError,
    VerificationFailure,
)

from verifier.collect import check_target, collect
from verifier.report import GATEWAY, TARGETS, render, validate

REVISION = "a" * 40


def rejected(code):
    return VerificationError(VerificationFailure(code=code))


class VerificationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.binding = object()
        self.gateway = SimpleNamespace(
            attestation=object(), client_binding=self.binding
        )
        self.models = SimpleNamespace(
            attestations=[object(), object()], client_binding=self.binding
        )
        self.client = AsyncMock()
        self.client.fetch_gateway_attestation.return_value = self.gateway
        self.client.fetch_model_attestations.return_value = self.models
        self.verify_gateway = self.enterContext(
            patch("verifier.collect.verify_gateway_attestation")
        )
        self.verify_gateway.return_value = SimpleNamespace(
            tls_binding=SimpleNamespace(kind="attested")
        )
        self.verify_model = self.enterContext(
            patch("verifier.collect.verify_model_attestation")
        )

    async def test_complete_run_and_public_formats(self):
        self.verify_model.side_effect = [
            None,
            rejected("policy.gpu_evidence_required"),
            None,
            None,
        ]
        with patch("verifier.collect.AttestationClient", return_value=self.client):
            data = await collect(REVISION)

        self.client.fetch_gateway_attestation.assert_awaited_once_with(
            include_spki_fingerprint=True
        )
        self.verify_gateway.assert_awaited_once_with(
            self.gateway.attestation, self.binding
        )
        self.assertEqual(self.verify_model.await_count, 4)
        for call in self.verify_model.await_args_list:
            self.assertIs(call.args[1], self.binding)
            self.assertEqual(call.kwargs["policy"].gpu_evidence, "required")

        self.assertEqual(
            [row["status"] for row in data["targets"]], ["Pass", "Fail", "Pass"]
        )
        files = render(data)
        self.assertEqual(validate(json.loads(files["report.json"]), REVISION), data)
        self.assertIn("Fail | 1/2 | verified, missing_gpu", files["report.md"])
        self.assertIn("Not checked", files["report.md"])

    async def test_retry_limit_preserves_other_observations(self):
        fetch = self.client.fetch_model_attestations
        error = ApiError(ApiFailure(code="api.http_status", retryable=True))
        fetch.side_effect = [error, error, self.models]

        with (
            patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
            patch("verifier.collect.AttestationClient", return_value=self.client),
        ):
            rows = (await collect(REVISION))["targets"]

        self.assertEqual(fetch.await_count, 3)
        self.assertEqual(rows[1]["status"], "Inconclusive")
        self.assertEqual(rows[2]["status"], "Pass")

    async def test_empty_response_is_inconclusive(self):
        self.models.attestations = []
        row = await check_target(self.client, TARGETS[1])

        self.assertEqual(row["status"], "Inconclusive")
        self.assertEqual(row["error"], "no_reports")
        self.verify_model.assert_not_awaited()

    async def test_transient_fetch_gets_one_new_request(self):
        error = ApiError(ApiFailure(code="api.transport_failed", retryable=True))
        fetch = self.client.fetch_gateway_attestation
        fetch.side_effect = [error, self.gateway]
        with patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock):
            row = await check_target(self.client, GATEWAY)

        self.assertEqual(fetch.await_count, 2)
        self.assertEqual(row["status"], "Pass")

    async def test_gateway_requires_attested_tls_binding(self):
        self.verify_gateway.return_value.tls_binding.kind = "none"

        row = await check_target(self.client, GATEWAY)

        self.assertEqual(row["status"], "Fail")
        self.assertEqual(row["reports"], ["binding_mismatch"])

    async def test_fetch_rejects_wrong_nonce_without_retry(self):
        fetch = self.client.fetch_gateway_attestation
        fetch.side_effect = ApiError(ApiFailure(code="api.nonce_mismatch"))
        row = await check_target(self.client, GATEWAY)

        fetch.assert_awaited_once()
        self.assertEqual(row["status"], "Fail")
        self.assertEqual(row["error"], "binding_mismatch")

    async def test_unavailable_evidence_is_not_a_rejection(self):
        self.verify_model.side_effect = [None, rejected("quote.collateral_unavailable")]
        row = await check_target(self.client, TARGETS[1])

        self.assertEqual(row["status"], "Inconclusive")
        self.assertEqual(row["reports"], ["verified", "unavailable"])

    async def test_deadline_preserves_rejection_and_report_count(self):
        async def check(report, binding, policy):
            if report is self.models.attestations[0]:
                raise rejected("gpu.attestation_rejected")
            await asyncio.sleep(60)

        self.verify_model.side_effect = check
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, TARGETS[1])

        self.assertEqual(row["status"], "Fail")
        self.assertEqual(row["reports"], ["rejected", "timeout"])
        self.assertEqual(row["total"], 2)

    async def test_failure_details_stay_private(self):
        self.verify_gateway.side_effect = RuntimeError("sensitive")
        self.verify_model.side_effect = VerificationError(
            VerificationFailure(
                code="binding.nonce_mismatch", details={"reason": "sensitive"}
            )
        )

        with patch("verifier.collect.AttestationClient", return_value=self.client):
            data = await collect(REVISION)

        self.assertEqual(data["targets"][0]["status"], "Inconclusive")
        for content in render(data).values():
            self.assertNotIn("sensitive", content)
