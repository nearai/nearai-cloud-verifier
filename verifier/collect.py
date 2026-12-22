"""Collect public observations without inference or credentials."""

import asyncio
from datetime import UTC, datetime
from importlib.metadata import version

from nearai_inference_sdk import (
    ApiError,
    AttestationClient,
    ModelAttestationPolicy,
    VerificationError,
    verify_gateway_attestation,
    verify_model_attestation,
)

from .report import GATEWAY, SDK_VERSION, TARGETS, observation, result

TARGET_TIMEOUT = 120
GPU_REQUIRED = ModelAttestationPolicy(gpu_evidence="required")


def failure_code(error):
    # SDK messages and details may include data from the response.
    if isinstance(error, TimeoutError):
        return "timeout"
    if not isinstance(error, (ApiError, VerificationError)):
        return "check_error"

    code = error.failure.code
    if code == "policy.gpu_evidence_required":
        return "missing_gpu"
    if code == "api.nonce_mismatch" or code.startswith("binding."):
        return "binding_mismatch"
    if isinstance(error, ApiError) or code in {
        "quote.collateral_unavailable",
        "gpu.nras_request_failed",
        "gpu.nras_response_invalid",
        "gpu.jwks_request_failed",
        "provenance.compose_file_request_failed",
        "provenance.image_request_failed",
    }:
        return "unavailable"
    return "rejected"


async def fetch(client, target):
    for attempt in range(2):
        try:
            if target == GATEWAY:
                fetched = await client.fetch_gateway_attestation(
                    include_spki_fingerprint=True
                )
                return [fetched.attestation], fetched.client_binding
            fetched = await client.fetch_model_attestations(target)
            return fetched.attestations, fetched.client_binding
        except (ApiError, TimeoutError) as error:
            if attempt or (isinstance(error, ApiError) and not error.retryable):
                raise
            await asyncio.sleep(1)


async def check_target(client, target):
    reports = []
    outcomes = []
    try:
        async with asyncio.timeout(TARGET_TIMEOUT):
            reports, binding = await fetch(client, target)
            if not reports:
                return result(target, [], "no_reports")

            for report in reports:
                try:
                    if target == GATEWAY:
                        verified = await verify_gateway_attestation(report, binding)
                        if verified.tls_binding.kind != "attested":
                            outcomes.append("binding_mismatch")
                            continue
                    else:
                        await verify_model_attestation(
                            report, binding, policy=GPU_REQUIRED
                        )
                except Exception as error:  # noqa: BLE001 - isolate each report
                    outcomes.append(failure_code(error))
                else:
                    outcomes.append("verified")
    except Exception as error:  # noqa: BLE001 - continue with other targets
        code = failure_code(error)
        if not reports:
            return result(target, [], code)
        # A deadline must not erase completed checks or reduce the denominator.
        outcomes.extend([code] * (len(reports) - len(outcomes)))
    return result(target, outcomes)


async def collect(revision):
    if version("nearai-inference-sdk") != SDK_VERSION:
        raise RuntimeError("Install the locked verifier dependencies")
    started = datetime.now(UTC)
    client = AttestationClient()
    targets = [await check_target(client, target) for target in TARGETS]
    return observation(started, revision, targets)
