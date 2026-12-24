import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import DEFAULT, AsyncMock, call, patch

import httpx
from nearai_inference_sdk import (
    ApiError,
    ApiFailure,
    AttestationClient,
    VerificationError,
    VerificationFailure,
    schemas,
)
from nearai_inference_sdk.utils.fetch import FetchResponse

from verifier.collect import check_target, collect
from verifier.report import GATEWAY, render, validate

REVISION = "a" * 40
MODELS = ["test/alpha", "test/beta"]


def rejected(code):
    return VerificationError(VerificationFailure(code=code))


def verified_model(*, snp=False):
    measurements = SimpleNamespace(snp_launch_measurement="measured" if snp else None)
    return SimpleNamespace(
        gpu_evidence="verified",
        deployment=SimpleNamespace(runtime_measurements=measurements),
    )


def sdk_response(url, **_):
    """Build synthetic responses and let the SDK decode them as usual."""
    params = httpx.URL(url).params
    base = schemas.CloudAttestationSchema(
        request_nonce=params["nonce"],
        signing_algo="ecdsa",
        signing_address=bytes(20).hex(),
        intel_quote="test",
        event_log=[],
    )
    fields = base.model_dump(exclude_none=True)
    fields["info"] = schemas.CloudInfoSchema(
        tcb_info=schemas.CloudTcbInfoSchema(app_compose="")
    )

    if "model" not in params:
        response = schemas.CloudGatewayAttestationResponseSchema(
            gateway_attestation=schemas.CloudGatewayAttestationSchema(
                **fields, report_data=""
            )
        )
    else:
        names = MODELS if params["model"] == MODELS[0] else [None]
        response = schemas.CloudModelAttestationResponseSchema(
            model_attestations=[
                schemas.CloudModelAttestationSchema(**fields, model_name=name)
                for name in names
            ]
        )

    return FetchResponse(
        status=200, body=response.model_dump_json(exclude_none=True).encode()
    )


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
            attestations=[SimpleNamespace(reported_model_name=None) for _ in range(2)],
            client_binding=self.binding,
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
        self.verify_model.return_value = verified_model()

    async def test_complete_run_and_public_formats(self):
        self.verify_model.side_effect = [
            DEFAULT,
            rejected("policy.gpu_evidence_required"),
            verified_model(snp=True),
            DEFAULT,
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
        self.assertIn(
            "Gateway | TDX | — | ✅ Bound | 1/1 | ✅ Pass", files["report.md"]
        )
        self.assertIn("TDX ×1 | NRAS ×1 | — | 1/2 | ❌ Fail", files["report.md"])
        self.assertIn(
            "SEV-SNP ×1 · TDX ×1 | NRAS | — | 2/2 | ✅ Pass", files["report.md"]
        )
        self.assertIn("Missing GPU evidence", files["report.md"])
        self.assertNotIn("verified, verified", files["report.md"])
        self.assertNotIn("measured", files["report.json"])
        self.assertEqual(data["summary"]["model_cpu_tees"], {"tdx": 2, "sev-snp": 1})
        self.assertEqual(data["summary"]["gpu_verified"], 3)
        self.assertEqual(data["summary"]["reports_verified"], 4)
        self.assertEqual(data["summary"]["reports_returned"], 5)
        self.assertEqual(data["summary"]["failed_checks"], 1)
        self.assertIsNone(data["targets"][1]["hardware"][1])
        self.assertIn("Not checked", files["report.md"])

    async def test_unconfirmed_gpu_cannot_contribute_verified_hardware(self):
        self.verify_model.return_value.gpu_evidence = "not_provided"
        row = await check_target(self.client, MODELS[0])

        self.assertEqual(row["status"], "Fail")
        self.assertEqual(row["hardware"], [None, None])
        self.assertEqual(row["reports"], ["missing_gpu", "missing_gpu"])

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

    async def test_missing_gateway_fingerprint_fails_in_published_report(self):
        with patch(
            "nearai_inference_sdk.core.cloud_api.default_fetch",
            side_effect=sdk_response,
        ):
            data = await collect(REVISION)

        self.verify_gateway.assert_not_awaited()
        files = render(data)
        published = validate(json.loads(files["report.json"]), REVISION)
        gateway = published["targets"][0]
        self.assertEqual(gateway["status"], "Fail")
        self.assertEqual(gateway["error"], "binding_mismatch")
        self.assertIn(
            "Gateway | Unverified | — | Unverified | 0/0 | ❌ Fail", files["report.md"]
        )
        self.assertIn("**Gateway** — Binding mismatch", files["report.md"])

    async def test_gateway_transport_and_other_decoder_errors_are_inconclusive(self):
        for error in [OSError(), FetchResponse(status=200, body=b"{}")]:
            with (
                self.subTest(error=error),
                patch(
                    "nearai_inference_sdk.core.cloud_api.default_fetch",
                    side_effect=[error, error],
                ),
                patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
            ):
                row = await check_target(AttestationClient(), GATEWAY)

                self.assertEqual(row["status"], "Inconclusive")
                self.assertEqual(row["error"], "unavailable")

    async def test_reported_model_name_must_match_when_present(self):
        with patch(
            "nearai_inference_sdk.core.cloud_api.default_fetch",
            side_effect=sdk_response,
        ):
            data = await collect(REVISION)

        files = render(data)
        published = validate(json.loads(files["report.json"]), REVISION)
        mixed, unnamed = published["targets"][1:]
        self.assertEqual(mixed["target"], MODELS[0])
        self.assertEqual(mixed["status"], "Fail")
        self.assertEqual(mixed["reports"], ["verified", "model_mismatch"])
        self.assertIn("1/2 | ❌ Fail", files["report.md"])
        self.assertIn("Model name mismatch", files["report.md"])
        self.assertEqual(unnamed["status"], "Pass")
        self.assertEqual(unnamed["reports"], ["verified"])
        self.assertEqual(self.verify_model.await_count, 2)

    async def test_model_mismatch_is_preserved_when_another_report_times_out(self):
        self.models.attestations[1].reported_model_name = MODELS[1]

        async def slow_check(*args, **kwargs):
            await asyncio.sleep(60)

        self.verify_model.side_effect = slow_check
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, MODELS[0])

        self.assertEqual(row["reports"], ["timeout", "model_mismatch"])
        self.assertEqual(row["status"], "Fail")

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
        self.verify_model.side_effect = [error, DEFAULT, error, error]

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
        self.verify_model.side_effect = [error, DEFAULT]

        row = await check_target(self.client, MODELS[0])

        self.assertEqual(self.verify_model.await_count, 2)
        self.assertEqual(row["reports"], ["rejected", "verified"])
        self.assertEqual(row["status"], "Fail")

    async def test_unavailable_evidence_is_not_a_rejection(self):
        self.verify_model.side_effect = [
            DEFAULT,
            rejected("quote.collateral_unavailable"),
        ]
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
