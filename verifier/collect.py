"""Collect public observations without inference or credentials."""

import asyncio
from datetime import UTC, datetime
from importlib.metadata import version

import httpx
from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    NO_ALIASING_HEADER,
    ApiError,
    AttestationClient,
    CpuVerifiers,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    VerificationError,
    create_default_amd_cpu_verifier,
    verify_gateway_attestation,
    verify_model_attestation,
)

from .diagnostics import TargetDiagnostics
from .report import GATEWAY, SDK_VERSION, observation, result, valid_model_id

TARGET_TIMEOUT = 120
MAX_CONCURRENT_TARGETS = 4
GPU_REQUIRED = ModelAttestationPolicy(gpu_evidence="required")
AMD_KDS_PROXY = "https://cloud.near.ai/api/proxy/kds"


class AmdVerifier:
    """Select the collateral source for the two attempts of a single report."""

    def __init__(self):
        self.use_proxy = False

    async def __call__(self, evidence):
        if self.use_proxy:
            verify = create_default_amd_cpu_verifier(kds_url=AMD_KDS_PROXY)
            return await verify(evidence)

        verify = create_default_amd_cpu_verifier()
        try:
            return await verify(evidence)
        except VerificationError as error:
            # Intel collateral failures use the same code outside this callback.
            self.use_proxy = (
                error.retryable and error.failure.code == "quote.collateral_unavailable"
            )
            raise


def select_models(catalog):
    if not isinstance(catalog, dict) or not isinstance(catalog.get("data"), list):
        raise TypeError("Invalid model list")
    if catalog.get("has_more") or catalog.get("next"):
        raise ValueError("Incomplete model list")

    models = set()
    for entry in catalog["data"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("owned_by"), str):
            raise TypeError("Missing model owner")
        if not entry["owned_by"].strip():
            raise ValueError("Empty model owner")
        if entry["owned_by"] == "nearai":
            if not valid_model_id(entry.get("id")):
                raise ValueError("Invalid model ID")
            models.add(entry["id"])
    return sorted(models)


async def discover_models():
    url = f"{DEFAULT_NEAR_AI_CLOUD_BASE_URL}/models"
    async with httpx.AsyncClient(timeout=20) as http:
        for attempt in range(2):
            try:
                async with asyncio.timeout(30):
                    response = await http.get(url, headers={NO_ALIASING_HEADER: "true"})
                    response.raise_for_status()
                    return select_models(response.json())
            except (httpx.HTTPError, TimeoutError):
                if attempt:
                    raise
                await asyncio.sleep(1)


def has_timeout(error: BaseException | None) -> bool:
    """Follow SDK and Python exception chains without reading error messages."""
    seen = set()
    while error is not None and id(error) not in seen:
        if isinstance(error, (TimeoutError, httpx.TimeoutException)):
            return True
        seen.add(id(error))

        cause = error.__cause__
        if cause is None and isinstance(error, (ApiError, VerificationError)):
            cause = error.cause
        if cause is None and not error.__suppress_context__:
            cause = error.__context__
        error = cause
    return False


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
    if isinstance(error, ApiError) and code == "api.invalid_response":
        details = error.failure.details or {}
        if (
            details.get("path") == "gateway_attestation.tls_cert_fingerprint"
            and details.get("expected") == "present"
            and details.get("actual") == "missing"
        ):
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


async def fetch(client, target, diagnostics):
    for attempt in range(2):
        diagnostics.begin("fetch", attempt + 1)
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
            diagnostics.record(
                failure_code(error), retry=True, sdk_timeout=has_timeout(error)
            )
            await asyncio.sleep(1)


async def verify_once(target, report, binding, amd) -> tuple[str, str | None]:
    if target == GATEWAY:
        verified = await verify_gateway_attestation(report, binding)
        if verified.tls_binding.kind != "attested":
            return "binding_mismatch", None
        return "verified", "tdx"

    verified = await verify_model_attestation(
        report,
        binding,
        policy=GPU_REQUIRED,
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(amd=amd)),
    )
    if verified.gpu_evidence != "verified":
        return "missing_gpu", None

    measurements = verified.deployment.runtime_measurements
    cpu = "sev-snp" if measurements.snp_launch_measurement is not None else "tdx"
    return "verified", cpu


async def verify_report(
    target, report, binding, diagnostics, number
) -> tuple[str, str | None]:
    """Return a public outcome and the CPU TEE only for verified reports."""
    amd = AmdVerifier()
    for attempt in range(2):
        diagnostics.begin("verify", attempt + 1, number, amd_proxy=amd.use_proxy)
        try:
            code, cpu = await verify_once(target, report, binding, amd)
        except Exception as error:  # noqa: BLE001 - isolate each report
            code = failure_code(error)
            retry = (
                attempt == 0
                and isinstance(error, VerificationError)
                and error.retryable
                and code == "unavailable"
            )
            diagnostics.record(code, retry=retry, sdk_timeout=has_timeout(error))
            if not retry:
                return code, None
            # Retry the same evidence without fetching a replacement report.
            await asyncio.sleep(1)
        else:
            diagnostics.record(code)
            return code, cpu


async def check_target(client, target, stream=None):
    reports = []
    outcomes = []
    diagnostics = TargetDiagnostics(stream, target, TARGET_TIMEOUT)
    deadline = asyncio.timeout(TARGET_TIMEOUT)
    try:
        async with deadline:
            reports, binding = await fetch(client, target, diagnostics)
            if not reports:
                diagnostics.record("no_reports")
                return result(target, [], "no_reports")
            diagnostics.record("fetched", report_count=len(reports))

            # Check the entire batch before a slow verification can time out.
            outcomes = [None] * len(reports)
            cpu_tees = [None] * len(reports)
            if target != GATEWAY:
                for index, report in enumerate(reports):
                    diagnostics.begin("model_check", 1, index + 1)
                    if report.reported_model_name not in (None, target):
                        outcomes[index] = "model_mismatch"
                        diagnostics.record("model_mismatch")

            for index, report in enumerate(reports):
                if outcomes[index] is None:
                    outcomes[index], cpu_tees[index] = await verify_report(
                        target, report, binding, diagnostics, index + 1
                    )
    except Exception as error:  # noqa: BLE001 - continue with other targets
        code = failure_code(error)
        if deadline.expired():
            diagnostics.record(code, deadline=True)
        else:
            diagnostics.record(code, sdk_timeout=has_timeout(error))
        if not reports:
            return result(target, [], code)
        # A deadline must not erase completed checks or reduce the denominator.
        outcomes = [outcome or code for outcome in outcomes]
    return result(target, outcomes, cpu_tees=cpu_tees)


async def collect(revision, diagnostics=None):
    if version("nearai-inference-sdk") != SDK_VERSION:
        raise RuntimeError("Install the locked verifier dependencies")
    started = datetime.now(UTC)
    models = []
    try:
        models = await discover_models()
        catalog_error = None if models else "no_models"
    except (httpx.HTTPError, TimeoutError):
        catalog_error = "unavailable"
    except (TypeError, ValueError):
        catalog_error = "invalid_catalog"

    client = AttestationClient()
    limit = asyncio.Semaphore(MAX_CONCURRENT_TARGETS)

    async def check(target):
        async with limit:
            return await check_target(client, target, diagnostics)

    targets = await asyncio.gather(*(check(target) for target in [GATEWAY, *models]))
    return observation(started, revision, models, targets, catalog_error)
