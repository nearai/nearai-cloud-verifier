import asyncio
import json
import unittest
from io import StringIO
from types import SimpleNamespace
from unittest.mock import DEFAULT, AsyncMock, call, patch

import aiohttp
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

from verifier.collect import AMD_KDS_PROXY, check_target, collect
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


async def verify_snp_model(report, binding, *, policy, verifiers):
    await verifiers.cpu.amd(report)
    return verified_model(snp=True)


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
        self.log = StringIO()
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

    def events(self):
        return [
            dict(field.split("=", 1) for field in line.split())
            for line in self.log.getvalue().splitlines()
        ]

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
            verifiers = verification.kwargs["verifiers"]
            self.assertIsNone(verifiers.cpu.intel)
            self.assertIsNone(verifiers.gpu)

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

    async def test_diagnostic_write_failure_keeps_verification_results(self):
        with patch.object(self.log, "write", side_effect=OSError()):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(row["reports"], ["verified", "verified"])
        self.assertEqual(row["status"], "Pass")

    async def test_transient_fetch_gets_one_new_request(self):
        error = ApiError(ApiFailure(code="api.transport_failed", retryable=True))
        fetch = self.client.fetch_gateway_attestation
        fetch.side_effect = [error, self.gateway]
        with patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock):
            row = await check_target(self.client, GATEWAY, self.log)

        self.assertEqual(fetch.await_count, 2)
        self.assertEqual(row["status"], "Pass")
        first, second, verification = self.events()
        self.assertEqual(first["target"], GATEWAY)
        self.assertEqual(first["stage"], "fetch")
        self.assertEqual(first["attempt"], "1")
        self.assertEqual(first["outcome"], "unavailable")
        self.assertEqual(first["retry"], "true")
        self.assertEqual(second["attempt"], "2")
        self.assertEqual(second["outcome"], "fetched")
        self.assertEqual(second["reports"], "1")
        self.assertEqual(verification["attempt"], "1")
        self.assertEqual(verification["outcome"], "verified")

    async def test_deadline_during_fetch_records_the_active_attempt(self):
        async def slow_fetch(target):
            await asyncio.sleep(60)

        self.client.fetch_model_attestations.side_effect = slow_fetch
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(row["error"], "timeout")
        self.assertEqual(row["total"], 0)
        self.verify_model.assert_not_awaited()
        (event,) = self.events()
        self.assertEqual(event["target"], MODELS[0])
        self.assertEqual(event["stage"], "fetch")
        self.assertEqual(event["attempt"], "1")
        self.assertEqual(event["outcome"], "timeout")
        self.assertEqual(event["source"], "target_deadline")
        self.assertEqual(event["target_timeout_s"], "0.05")
        self.assertGreater(int(event["elapsed_ms"]), 0)
        self.assertGreaterEqual(int(event["target_ms"]), int(event["elapsed_ms"]))

    async def test_deadline_during_retry_wait_does_not_claim_another_attempt(self):
        fetch = self.client.fetch_model_attestations
        fetch.side_effect = TimeoutError("sensitive")
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(row["error"], "timeout")
        fetch.assert_awaited_once()
        first, deadline = self.events()
        self.assertEqual(first["source"], "sdk")
        self.assertEqual(first["retry"], "true")
        self.assertEqual(deadline["source"], "target_deadline")
        self.assertEqual(deadline["waiting_for_retry"], "true")
        self.assertEqual(deadline["attempt"], "1")
        self.assertNotIn("sensitive", self.log.getvalue())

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

    async def test_sdk_fetch_timeouts_are_distinct_from_connection_failures(self):
        for target in (GATEWAY, MODELS[0]):
            for error_type, outcome in (
                (aiohttp.ConnectionTimeoutError, "timeout"),
                (httpx.ReadTimeout, "timeout"),
                (aiohttp.ClientConnectionError, "unavailable"),
            ):
                with (
                    self.subTest(target=target, error=error_type),
                    patch(
                        "nearai_inference_sdk.core.cloud_api.default_fetch",
                        side_effect=error_type("sensitive"),
                    ) as transport,
                    patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
                ):
                    self.log = StringIO()
                    row = await check_target(AttestationClient(), target, self.log)

                    self.assertEqual(row["error"], "unavailable")
                    self.assertEqual(row["status"], "Inconclusive")
                    self.assertEqual(transport.await_count, 2)
                    first, last = self.events()
                    self.assertEqual(first["retry"], "true")
                    self.assertNotIn("retry", last)
                    for event in (first, last):
                        self.assertEqual(event["outcome"], outcome)
                        if outcome == "timeout":
                            self.assertEqual(event["source"], "sdk")
                        else:
                            self.assertNotIn("source", event)
                    self.assertNotIn("sensitive", self.log.getvalue())

    async def test_wrapped_verification_timeout_is_scoped_to_one_attempt(self):
        cause = RuntimeError("sensitive")
        cause.__cause__ = httpx.ConnectTimeout("sensitive")
        timeout = VerificationError(
            VerificationFailure(code="quote.collateral_unavailable", retryable=True),
            cause=cause,
        )
        self.verify_model.side_effect = [timeout, DEFAULT, timeout, timeout]

        with patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(row["reports"], ["verified", "unavailable"])
        _, first, success, retry, last = self.events()
        for event in (first, retry, last):
            self.assertEqual(event["outcome"], "timeout")
            self.assertEqual(event["source"], "sdk")
        self.assertEqual(success["outcome"], "verified")
        self.assertNotIn("source", success)
        self.assertNotIn("sensitive", self.log.getvalue())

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
            row = await check_target(self.client, MODELS[0], self.log)

        self.client.fetch_model_attestations.assert_awaited_once_with(MODELS[0])
        first, second = self.models.attestations
        self.assertEqual(
            [check.args[0] for check in self.verify_model.await_args_list],
            [first, first, second, second],
        )
        self.assertEqual(row["reports"], ["verified", "unavailable"])
        self.assertEqual(row["status"], "Inconclusive")
        checks = [event for event in self.events() if event["stage"] == "verify"]
        self.assertTrue(all("amd_proxy" not in event for event in checks))
        self.assertEqual([event["report"] for event in checks], ["1", "1", "2", "2"])
        self.assertEqual([event["attempt"] for event in checks], ["1", "2", "1", "2"])
        self.assertEqual(
            [event.get("retry") for event in checks], ["true", None, "true", None]
        )

    async def test_amd_proxy_is_used_only_for_the_affected_report_retry(self):
        unavailable = VerificationError(
            VerificationFailure(code="quote.collateral_unavailable", retryable=True)
        )
        direct = AsyncMock(side_effect=[unavailable, None])
        proxy = AsyncMock()
        self.verify_model.side_effect = verify_snp_model

        with (
            patch(
                "verifier.collect.create_default_amd_cpu_verifier",
                side_effect=[direct, proxy, direct],
            ) as factory,
            patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
        ):
            row = await check_target(self.client, MODELS[0], self.log)

        first, second = self.models.attestations
        self.client.fetch_model_attestations.assert_awaited_once_with(MODELS[0])
        self.assertEqual(
            factory.call_args_list, [call(), call(kds_url=AMD_KDS_PROXY), call()]
        )
        self.assertEqual(direct.await_args_list, [call(first), call(second)])
        proxy.assert_awaited_once_with(first)
        self.assertEqual(row["reports"], ["verified", "verified"])
        self.assertTrue(all(h["cpu_tee"] == "sev-snp" for h in row["hardware"]))
        proxied = [event for event in self.events() if "amd_proxy" in event]
        self.assertEqual([(e["report"], e["attempt"]) for e in proxied], [("1", "2")])

    async def test_amd_proxy_failure_does_not_add_another_retry(self):
        unavailable = VerificationError(
            VerificationFailure(code="quote.collateral_unavailable", retryable=True)
        )
        direct = AsyncMock(side_effect=unavailable)
        proxy = AsyncMock(
            side_effect=[unavailable, rejected("quote.verification_failed")]
        )
        self.verify_model.side_effect = verify_snp_model

        with (
            patch(
                "verifier.collect.create_default_amd_cpu_verifier",
                side_effect=[direct, proxy, direct, proxy],
            ) as factory,
            patch("verifier.collect.asyncio.sleep", new_callable=AsyncMock),
        ):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(factory.call_count, 4)
        self.assertEqual(row["reports"], ["unavailable", "rejected"])
        self.assertEqual(row["hardware"], [None, None])
        self.assertEqual(row["status"], "Fail")

    async def test_amd_rejection_and_non_retryable_failure_never_use_proxy(self):
        direct = AsyncMock(
            side_effect=[
                rejected("quote.verification_failed"),
                rejected("quote.collateral_unavailable"),
            ]
        )
        self.verify_model.side_effect = verify_snp_model

        with patch(
            "verifier.collect.create_default_amd_cpu_verifier", return_value=direct
        ) as factory:
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(factory.call_args_list, [call(), call()])
        self.assertEqual(row["reports"], ["rejected", "unavailable"])
        self.assertEqual(row["status"], "Fail")

    async def test_rejection_is_never_retried(self):
        error = VerificationError(
            VerificationFailure(code="gpu.attestation_rejected", retryable=True),
            cause=TimeoutError(),
        )
        self.verify_model.side_effect = [error, DEFAULT]

        row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(self.verify_model.await_count, 2)
        self.assertEqual(row["reports"], ["rejected", "verified"])
        self.assertEqual(row["status"], "Fail")
        _, rejection, _ = self.events()
        self.assertEqual(rejection["outcome"], "rejected")
        self.assertNotIn("source", rejection)

    async def test_unavailable_evidence_is_not_a_rejection(self):
        self.verify_model.side_effect = [
            DEFAULT,
            rejected("quote.collateral_unavailable"),
        ]
        row = await check_target(self.client, MODELS[0])

        self.assertEqual(row["status"], "Inconclusive")
        self.assertEqual(row["reports"], ["verified", "unavailable"])

    async def test_deadline_preserves_rejection_and_report_count(self):
        async def check(report, binding, *, policy, verifiers):
            if report is self.models.attestations[0]:
                raise rejected("gpu.attestation_rejected")
            await asyncio.sleep(60)

        self.verify_model.side_effect = check
        with patch("verifier.collect.TARGET_TIMEOUT", 0.05):
            row = await check_target(self.client, MODELS[0], self.log)

        self.assertEqual(row["status"], "Fail")
        self.assertEqual(row["reports"], ["rejected", "timeout"])
        self.assertEqual(row["total"], 2)
        _, rejection, deadline = self.events()
        self.assertEqual(rejection["outcome"], "rejected")
        self.assertEqual(deadline["stage"], "verify")
        self.assertEqual(deadline["report"], "2")
        self.assertEqual(deadline["source"], "target_deadline")

    async def test_failure_details_stay_private(self):
        self.verify_gateway.side_effect = RuntimeError("sensitive")
        self.verify_model.side_effect = VerificationError(
            VerificationFailure(
                code="binding.sensitive", details={"reason": "sensitive"}
            )
        )
        self.models.attestations[1].reported_model_name = "sensitive"

        with patch("verifier.collect.AttestationClient", return_value=self.client):
            data = await collect(REVISION, diagnostics=self.log)

        self.assertEqual(data["targets"][0]["status"], "Inconclusive")
        self.assertNotIn("sensitive", self.log.getvalue())
        self.assertEqual(
            {event["outcome"] for event in self.events()},
            {"fetched", "check_error", "binding_mismatch", "model_mismatch"},
        )
        for content in render(data).values():
            self.assertNotIn("sensitive", content)
