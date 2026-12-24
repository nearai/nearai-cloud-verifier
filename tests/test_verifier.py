import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, call, patch

from nearai_inference_sdk import (
    ApiError,
    ApiFailure,
    VerificationError,
    VerificationFailure,
)

from verifier.collect import check_target, collect
from verifier.report import GATEWAY, render, validate

REVISION = "a" * 40
MODELS = ["test/alpha", "test/beta"]


def rejected(code):
    return VerificationError(VerificationFailure(code=code))


class VerificationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.discover = self.enterContext(
            patch("verifier.collect.discover_models", return_value=MODELS)
        )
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

        self.discover.assert_awaited_once_with()
        self.assertEqual(data["catalog"]["models"], MODELS)
        self.assertEqual(
            self.client.fetch_model_attestations.await_args_list,
            [call(model) for model in MODELS],
        )
        self.client.fetch_gateway_attestation.assert_awaited_once_with(
            include_spki_fingerprint=True
        )
        self.verify_gateway.assert_awaited_once_with(
            self.gateway.attestation, self.binding
        )
        self.assertEqual(self.verify_model.await_count, 4)
        for verification in self.verify_model.await_args_list:
            self.assertIs(verification.args[1], self.binding)
            self.assertEqual(verification.kwargs["policy"].gpu_evidence, "required")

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

        async def fetch_model(model):
            if model == MODELS[0]:
                raise error
            return self.models

        fetch.side_effect = fetch_model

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
        row = await check_target(self.client, MODELS[0])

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

    async def test_transient_verification_reuses_the_same_report_once(self):
        error = VerificationError(
            VerificationFailure(code="quote.collateral_unavailable", retryable=True)
        )
        self.verify_model.side_effect = [error, None, error, error]

        with patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock):
            row = await check_target(self.client, MODELS[0])

        self.client.fetch_model_attestations.assert_awaited_once_with(MODELS[0])
        first, second = self.models.attestations
        self.assertEqual(
            [check.args[0] for check in self.verify_model.await_args_list],
            [first, first, second, second],
        )
        self.assertEqual(row["reports"], ["verified", "unavailable"])
        self.assertEqual(row["status"], "Inconclusive")

    async def test_rejection_is_never_retried(self):
        error = VerificationError(
            VerificationFailure(code="gpu.attestation_rejected", retryable=True)
        )
        self.verify_model.side_effect = [error, None]

        row = await check_target(self.client, MODELS[0])

        self.assertEqual(self.verify_model.await_count, 2)
        self.assertEqual(row["reports"], ["rejected", "verified"])
        self.assertEqual(row["status"], "Fail")

    async def test_unavailable_evidence_is_not_a_rejection(self):
        self.verify_model.side_effect = [None, rejected("quote.collateral_unavailable")]
        row = await check_target(self.client, MODELS[0])

        self.assertEqual(row["status"], "Inconclusive")
        self.assertEqual(row["reports"], ["verified", "unavailable"])

    async def test_deadline_preserves_rejection_and_report_count(self):
        async def check(report, binding, policy):
            if report is self.models.attestations[0]:
                raise rejected("gpu.attestation_rejected")
            await asyncio.sleep(60)

        self.verify_model.side_effect = check
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, MODELS[0])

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
