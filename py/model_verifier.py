#!/usr/bin/env python3
"""Straightforward walkthrough for checking a NEAR AI Cloud attestation."""

import argparse
import base64
import dcap_qvl
import json
import re
import time
import os
import secrets
from hashlib import sha256

import requests

import golden
from snp_verifier import (
    DstackEvidence,
    SnpOptions,
    SnpResult,
    SnpVerificationError,
    UnsupportedTeeError,
    decode_dstack_attestation,
    load_min_tcb,
    verify_dstack_snp,
)

BASE_URL = os.environ.get("BASE_URL", "https://cloud-api.near.ai")
API_KEY = os.environ.get("API_KEY", "")

GPU_VERIFIER_API = "https://nras.attestation.nvidia.com/v3/attest/gpu"
SIGSTORE_SEARCH_BASE = "https://search.sigstore.dev/?hash="


def fetch_report(model, nonce, signing_algo="ecdsa", include_tls=False, signing_address=None):
    """Fetch attestation report from the API.

    Args:
        include_tls: if True, appends include_tls_fingerprint=true (response includes tls_cert_fingerprint in gateway_attestation and tls_certificate)
        signing_address: optional; narrows gateway quote to this signer
    """
    url = f"{BASE_URL}/v1/attestation/report?model={model}&nonce={nonce}&signing_algo={signing_algo}"
    if include_tls:
        url += "&include_tls_fingerprint=true"
    if signing_address:
        url += f"&signing_address={signing_address}"
    headers = {"Authorization": f"Bearer {API_KEY}"} if API_KEY else {}
    return requests.get(url, headers=headers, timeout=30).json()

def fetch_nvidia_verification(payload):
    """Submit GPU evidence to NVIDIA NRAS for verification."""
    return requests.post(GPU_VERIFIER_API, json=payload, timeout=30).json()


def base64url_decode_jwt_payload(jwt_token):
    """Decode the payload section of a JWT token."""
    payload_b64 = jwt_token.split(".")[1]
    padded = payload_b64 + "=" * ((4 - len(payload_b64) % 4) % 4)
    return base64.urlsafe_b64decode(padded).decode()


def _report_data_bytes(intel_result):
    """report_data from intel quote body (hex string → bytes)."""
    return bytes.fromhex(intel_result["quote"]["body"]["reportdata"].removeprefix("0x"))


def _signing_address_padded32(signing_address, signing_algo):
    """Signing address as 32 bytes (right-padded), per algo."""
    algo = signing_algo.lower()
    addr_hex = signing_address.removeprefix("0x") if algo == "ecdsa" else signing_address
    raw = bytes.fromhex(addr_hex)
    if len(raw) > 32:
        raise ValueError(
            f"Signing address is too long: expected at most 32 bytes, got {len(raw)}"
        )
    return raw.ljust(32, b"\x00")


def check_compose_manager_actions(report):
    """Verify compose-manager actions_hash matches SHA-256 of canonicalized actions.

    Canonicalization: json.dumps(actions, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False)
    Then: sha256(canonical.encode("utf-8")).hexdigest() == actions_hash

    Note: ensure_ascii=False is required because serde_json emits raw UTF-8 for
    non-ASCII, while Python defaults to \\uXXXX escaping. All DeploymentAction
    values are strings (no numeric type ambiguity).

    The report_data cross-check below is NOT hardware-bound: the quote field
    from compose-manager's response is not verified here (only the model proxy's
    quote is verified by check_tdx_quote). This is a self-consistency check.
    """
    cm = report.get("compose_manager_attestation")
    if not cm:
        print("\n⚠️  No compose_manager_attestation in report; skipping actions hash check")
        return

    print("\n🔐 Compose-manager actions hash")

    try:
        if isinstance(cm, str):
            cm = json.loads(cm)
        actions = cm.get("actions")
        actions_hash = cm.get("actions_hash")
    except (json.JSONDecodeError, ValueError) as e:
        print("  could not parse compose_manager_attestation:", e)
        return {"actions_hash_valid": False}

    if actions is None or actions_hash is None:
        print("  compose_manager_attestation present but missing actions/actions_hash — skipping")
        return

    canonical = json.dumps(actions, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    computed = sha256(canonical.encode("utf-8")).hexdigest()

    matches = computed == actions_hash
    print("  actions_hash matches SHA-256(canonicalize(actions)):", matches)
    if not matches:
        print("    expected:", computed)
        print("    actual:  ", actions_hash)

    # Self-consistency check: actions_hash should match report_data[:32] from
    # compose-manager's response. NOT hardware-bound (quote not verified here).
    cm_report_data = cm.get("report_data")
    binds_report_data = None
    if cm_report_data:
        try:
            report_data_bytes = bytes.fromhex(cm_report_data.removeprefix("0x"))
            rd_actions_hash = report_data_bytes[:32].hex()
            binds_report_data = rd_actions_hash == actions_hash
            print("  actions_hash matches compose-manager report_data[:32] (unverified quote):", binds_report_data)
            if not binds_report_data:
                print("    expected:", rd_actions_hash)
                print("    actual:  ", actions_hash)
        except ValueError as e:
            print("  could not decode compose-manager report_data:", e)

    return {"actions_hash_valid": matches, "binds_report_data": binds_report_data}


def check_report_data(attestation, request_nonce, intel_result):
    """Verify TDX report_data binds signing address and nonce (see check_report_data_bytes)."""
    return check_report_data_bytes(attestation, request_nonce, _report_data_bytes(intel_result))


def check_report_data_bytes(attestation, request_nonce, report_data):
    """Verify hardware report_data (TDX or SEV-SNP, 64 bytes) binds signing address and nonce.

    When attestation contains tls_cert_fingerprint (include_tls_fingerprint mode),
    report_data[0..32] = SHA256(signing_address_bytes || fingerprint_bytes) and
    report_data[32..64] = raw nonce.
    Otherwise, report_data[0..32] = padded signing address and
    report_data[32..64] = raw nonce.

    Returns dict with binds_address and embeds_nonce.
    """
    signing_algo = attestation.get("signing_algo", "ecdsa").lower()

    embedded_first32 = report_data[:32]
    embedded_second32 = report_data[32:64] if len(report_data) >= 64 else report_data[32:]

    tls_cert_fingerprint = attestation.get("tls_cert_fingerprint")

    if tls_cert_fingerprint:
        # TLS binding mode: report_data[0..32] = SHA256(signing_address || fingerprint)
        addr_hex = attestation["signing_address"]
        if signing_algo == "ecdsa":
            signing_addr_bytes = bytes.fromhex(addr_hex.removeprefix("0x"))
        else:
            signing_addr_bytes = bytes.fromhex(addr_hex)
        fp_bytes = bytes.fromhex(tls_cert_fingerprint)
        expected_first32 = sha256(signing_addr_bytes + fp_bytes).digest()
        binds_address = embedded_first32 == expected_first32

        print("Signing algorithm:", signing_algo)
        print("Report data binds signing address + TLS fingerprint:", binds_address)
        if not binds_address:
            print("  expected:", expected_first32.hex())
            print("  actual:  ", embedded_first32.hex())
    else:
        # Standard mode: report_data[0..32] = padded signing address
        expected_address = _signing_address_padded32(attestation["signing_address"], signing_algo)
        binds_address = embedded_first32 == expected_address

        print("Signing algorithm:", signing_algo)
        print("Report data binds signing address:", binds_address)
        if not binds_address:
            print("  expected:", expected_address.hex(), "actual:", embedded_first32.hex())

    # Nonce is always raw in second 32 bytes
    try:
        raw_nonce_bytes = bytes.fromhex(request_nonce)
    except ValueError:
        raw_nonce_bytes = b""
    embeds_nonce = (
        len(raw_nonce_bytes) == 32
        and len(embedded_second32) == 32
        and embedded_second32 == raw_nonce_bytes
    )
    print("Report data embeds request nonce:", embeds_nonce)
    if not embeds_nonce:
        print("  expected:", request_nonce)
        print("  actual:  ", embedded_second32.hex())

    return {"binds_address": binds_address, "embeds_nonce": embeds_nonce}


def check_gpu(attestation, request_nonce):
    """Verify GPU attestation evidence via NVIDIA NRAS.

    Returns dict with verification results.
    """
    payload = json.loads(attestation["nvidia_payload"])

    # Verify GPU uses the same request_nonce
    nonce_matches = payload["nonce"].lower() == request_nonce.lower()
    print("GPU payload nonce matches request_nonce:", nonce_matches)

    body = fetch_nvidia_verification(payload)

    jwt_token = body[0][1]
    verdict = json.loads(base64url_decode_jwt_payload(jwt_token))["x-nvidia-overall-att-result"]
    print("NVIDIA attestation verdict:", verdict)

    return {
        "nonce_matches": nonce_matches,
        "verdict": verdict,
    }


async def check_tdx_quote(attestation):
    """Verify Intel TDX quote via dcap-qvl verification service.

    Returns the full intel_result including decoded quote data.
    """
    intel_quote = attestation["intel_quote"]

    try:
        # Convert hex string to bytes
        intel_quote_bytes = bytes.fromhex(intel_quote)
        result = await dcap_qvl.get_collateral_and_verify(intel_quote_bytes)

        print("TDX quote verification result:", result.to_json())
        result_json = json.loads(result.to_json())

        print(f"Verification successful! Status: {result.status}")
        print(f"Advisory IDs: {result.advisory_ids}")
    except ValueError as e:
        print(f"Verification failed: {e}")
        return None

    # Extract report_data and mr_config from the verification result
    report_data = ""
    mr_config = ""
    if 'report' in result_json and 'TD10' in result_json['report']:
        td10 = result_json['report']['TD10']
        report_data = td10.get('report_data', "")
        mr_config = td10.get('mr_config_id', "")

    # UpToDate is ideal; OutOfDate still has valid quote — do not fail verification
    _tdx_status_ok = frozenset({"UpToDate", "OutOfDate"})
    _status = getattr(result, "status", None)
    _verified = _status in _tdx_status_ok if _status else False
    if _status == "OutOfDate":
        # Quote still verifies; Intel marks OutOfDate when the platform TCB level
        # is below their current advisory baseline—not a cryptographic failure.
        print("Intel TDX quote status: OutOfDate")

    # Create a result structure similar to the remote verification
    intel_result = {
        "quote": {
            "body": {
                "reportdata": report_data,
                "mrconfig": mr_config
            }
        },
        "verified": _verified,
    }

    print("Intel TDX quote verified:", intel_result["verified"])
    
    return intel_result

def extract_sigstore_links(compose):
    """Extract all @sha256:xxx image digests and return Sigstore search links."""
    if not compose:
        return []

    # Match @sha256:hexdigest pattern in Docker compose
    pattern = r'@sha256:([0-9a-f]{64})'
    digests = re.findall(pattern, compose)

    # Deduplicate digests while preserving order
    seen = set()
    unique_digests = []
    for digest in digests:
        if digest not in seen:
            seen.add(digest)
            unique_digests.append(digest)

    return [f"{SIGSTORE_SEARCH_BASE}sha256:{digest}" for digest in unique_digests]


def _parsed_tcb_info(attestation):
    """Return parsed tcb_info dict or None (shared by Sigstore + compose display)."""
    raw = attestation.get("info") or {}
    tcb_info = raw.get("tcb_info") if isinstance(raw, dict) else None
    if tcb_info is None:
        return None
    if isinstance(tcb_info, str):
        tcb_info = json.loads(tcb_info)
    return tcb_info if isinstance(tcb_info, dict) else None


def check_sigstore_links(links):
    """Check that Sigstore links are accessible (not 404)."""
    results = []
    for link in links:
        try:
            response = requests.head(link, timeout=10, allow_redirects=True)
            accessible = response.status_code < 400
            results.append((link, accessible, response.status_code))
        except requests.RequestException as e:
            results.append((link, False, str(e)))
    return results


def show_sigstore_provenance(attestation):
    """Extract and display Sigstore provenance links from attestation."""
    tcb_info = _parsed_tcb_info(attestation) or {}
    compose = tcb_info.get("app_compose")
    if not compose:
        return

    sigstore_links = extract_sigstore_links(compose)
    if not sigstore_links:
        return

    print("\n🔐 Sigstore provenance")
    print("Checking Sigstore accessibility for container images...")
    link_results = check_sigstore_links(sigstore_links)

    for link, accessible, status in link_results:
        if accessible:
            print(f"  ✓ {link} (HTTP {status})")
        else:
            print(f"  ✗ {link} (HTTP {status})")


def show_compose(attestation, intel_result):
    """Display the Docker compose manifest and verify against mr_config from verified quote.

    Returns True when '01' + sha256(app_compose) is the prefix of the quote's mr_config, False when
    it is not, and None when the report has no app_compose.
    """
    tcb_info = _parsed_tcb_info(attestation) or {}
    app_compose = tcb_info.get("app_compose")
    if not app_compose:
        return
    docker_compose = json.loads(app_compose)["docker_compose_file"]
    print("\nDocker compose manifest attested by the enclave:")
    print(docker_compose)

    compose_hash = sha256(app_compose.encode()).hexdigest()
    print("Compose sha256:", compose_hash)

    mr_config = intel_result["quote"]["body"]["mrconfig"]
    print("mr_config (from verified quote):", mr_config)
    expected_mr_config = "01" + compose_hash
    matches = mr_config.lower().startswith(expected_mr_config.lower())
    print("mr_config matches compose hash:", matches)
    return matches


def _print_lookups(lookups):
    """Print one line per lookup; return the messages of those that were not accepted."""
    failures = []
    for lookup in lookups:
        if lookup.accepted:
            print(f"  ✓ {lookup.message()}")
        else:
            print(f"  ✗ {lookup.message()}")
            failures.append(lookup.message())
    return failures


def check_allowlist_images(allowlist, attestation):
    """Every image@sha256 in the attested boot app_compose must be an accepted allowlist entry."""
    print("\n🔐 Allowlist: images in the attested app_compose")
    try:
        tcb_info = _parsed_tcb_info(attestation) or {}
        app_compose = tcb_info.get("app_compose")
        compose_text = json.loads(app_compose)["docker_compose_file"] if app_compose else None
    except (ValueError, KeyError, TypeError):
        compose_text = None
    if not compose_text:
        return _print_lookups([golden.Lookup(golden.NOT_LISTED, "attested app_compose", None, "missing or unreadable")])
    refs = golden.extract_image_refs(compose_text)
    if not refs:
        return _print_lookups([golden.Lookup(golden.NOT_LISTED, "images in app_compose", None, "none found")])
    return _print_lookups([allowlist.image(name, digest) for name, digest in refs])


def _actions(cm):
    if isinstance(cm, str):
        cm = json.loads(cm)
    actions = cm.get("actions") if isinstance(cm, dict) else None
    return [a for a in actions or [] if isinstance(a, dict)]


def deployed_files(cm):
    """Actions of the compose files that are deployed: per file, its last compose_up/compose_down, kept if it is a compose_up.

    A compose_up without a file name cannot be grouped and is returned as it is, so that it is reported.
    """
    last = {}
    for action in _actions(cm):
        name = action.get("action")
        if name == "compose_up" and not isinstance(action.get("file"), str):
            last[id(action)] = action
        elif name in ("compose_up", "compose_down") and isinstance(action.get("file"), str):
            last.pop(action["file"], None)
            last[action["file"]] = action
    return [a for a in last.values() if a.get("action") == "compose_up"]


def check_allowlist_manager_image(allowlist, cm):
    """The image of the last compose_manager_started action must be an accepted allowlist entry."""
    try:
        started = [a for a in _actions(cm) if a.get("action") == "compose_manager_started"] if cm else []
    except ValueError:
        started = []
    if not started:
        return []
    print("\n🔐 Allowlist: compose-manager image")
    image = started[-1].get("image")
    if not isinstance(image, str) or "@sha256:" not in image:
        return _print_lookups([golden.Lookup(golden.NOT_LISTED, "compose-manager image", None, "no image@sha256 reported")])
    return _print_lookups([allowlist.image(image)])


def check_allowlist_compose_up(allowlist, cm, fetch=None, required=True):
    """Check every deployed compose file: listed hash, matching download, listed images in it."""
    print("\n🔐 Allowlist: deployed compose files")
    try:
        actions = deployed_files(cm) if cm else []
    except ValueError:
        actions = []
    if not actions:
        if not required:
            print("  no deployed compose file; nothing to check")
            return []
        return _print_lookups([golden.Lookup(golden.NOT_LISTED, "deployed compose file", None, "none reported")])
    failures = []
    for action in actions:
        path, commit, file_hash = action.get("file"), action.get("commit"), action.get("file_sha256")
        print(f"  compose file {path if isinstance(path, str) else '(no file name)'}")
        if not (isinstance(path, str) and isinstance(commit, str) and isinstance(file_hash, str)):
            failures += _print_lookups([golden.Lookup(golden.MISMATCH, "compose_up action", None, "file, commit or file_sha256 missing; cannot be verified")])
            continue
        listed = allowlist.compose_file(file_hash)
        failures += _print_lookups([listed])
        if not listed.accepted:
            continue
        body, download = golden.fetch_compose_file(listed.entry, commit, path, file_hash, fetch)
        failures += _print_lookups([download])
        if body is None:
            continue
        refs = golden.extract_image_refs(body.decode("utf-8", errors="replace"))
        if not refs:
            failures += _print_lookups([golden.Lookup(golden.NOT_LISTED, "images in compose file", None, "none found")])
        else:
            failures += _print_lookups([allowlist.image(name, digest) for name, digest in refs])
    return failures


def check_allowlist_actions(allowlist, cm, fetch=None, required=True):
    """Checks of the compose-manager attestation: its own image, then every deployed compose file."""
    return check_allowlist_manager_image(allowlist, cm) + check_allowlist_compose_up(allowlist, cm, fetch, required)


def _print_not_bound(title, message):
    print(f"\n🔐 {title}")
    return _print_lookups([golden.Lookup(golden.MISMATCH, message, None, "not checked")])


def check_allowlist_actions_if_bound(allowlist, cm, actions_result, fetch=None, required=True):
    """Run the action checks only when the existing actions check passed for this attestation.

    That check recomputes the actions hash and compares it with the report data of the
    compose-manager response; both must hold. Otherwise the actions are not graded.
    """
    if not (actions_result and actions_result.get("actions_hash_valid") is True and actions_result.get("binds_report_data") is True):
        if cm or required:
            return _print_not_bound("Allowlist: compose-manager actions", "compose-manager actions are not bound to the report data")
        return []
    return check_allowlist_actions(allowlist, cm, fetch, required)


def check_allowlist_os_image(allowlist, kind, os_image_hash, mrtd, rtmr0, rtmr1, rtmr2):
    """Hook, not called yet: the report fields parsed today do not expose these values.

    Call it with the OS image hash and the boot registers once they are read from a verified report.
    """
    print("\n🔐 Allowlist: OS image")
    return _print_lookups([allowlist.check_os_image(kind, os_image_hash, mrtd, rtmr0, rtmr1, rtmr2)])


def check_allowlist_app_id(allowlist, kind, app_id):
    """Hook, not called yet: the app id is not read from the report today."""
    print("\n🔐 Allowlist: app id")
    return _print_lookups([allowlist.check_app_id(kind, app_id)])


def select_cpu_tee(attestation):
    """Decide which CPU TEE a report carries. Fails closed on anything unrecognised.

    A present ``dstack_attestation`` is authoritative: if it is invalid the report fails, it
    does not fall back to ``intel_quote``. Returns ("tdx", intel_quote_hex) or
    ("sev-snp", DstackEvidence).
    """
    if "dstack_attestation" in attestation:
        evidence = decode_dstack_attestation(attestation["dstack_attestation"])
        if evidence.platform == "sev-snp":
            return "sev-snp", evidence
        if evidence.platform == "tdx":
            return "tdx", evidence.quote.hex()
        raise UnsupportedTeeError(f"unsupported TEE platform {evidence.platform!r}")
    if attestation.get("intel_quote"):
        return "tdx", attestation["intel_quote"]
    raise UnsupportedTeeError("report carries no CPU TEE evidence (no dstack_attestation or intel_quote)")


def show_snp_compose(attestation, snp_result):
    """Show the compose file and check it against the compose hash in the signed mr_config."""
    print("\nSEV-SNP launch configuration (HOST_DATA binds this document):")
    print("  key provider:", snp_result.key_provider)
    print("  compose_hash (from verified report):", snp_result.compose_hash)
    tcb_info = _parsed_tcb_info(attestation) or {}
    app_compose = tcb_info.get("app_compose")
    if not app_compose:
        print("  no app_compose in report; compose hash not compared")
        return {"compose_matches": None}
    print("\nDocker compose manifest attested by the enclave:")
    print(json.loads(app_compose)["docker_compose_file"])
    compose_hash = sha256(app_compose.encode()).hexdigest()
    print("Compose sha256:", compose_hash)
    matches = compose_hash == snp_result.compose_hash
    print("compose hash matches verified report:", matches)
    if not matches:
        raise SnpVerificationError("app_compose does not match the compose hash in the verified report")
    return {"compose_matches": True}


async def check_cpu_tee(attestation, request_nonce, snp_options=None):
    """Verify the CPU TEE evidence and its report_data binding.

    Intel TDX reports keep the existing checks. AMD SEV-SNP reports are verified in full and
    raise SnpVerificationError on any failure. Returns {"tee", "intel_result", "snp_result"}.
    """
    tee, evidence = select_cpu_tee(attestation)
    if tee == "tdx":
        print("\n🔐 Intel TDX quote")
        intel_result = await check_tdx_quote({**attestation, "intel_quote": evidence})
        print("\n🔐 TDX report data")
        check_report_data(attestation, request_nonce, intel_result)
        return {"tee": tee, "intel_result": intel_result, "snp_result": None}

    print("\n🔐 AMD SEV-SNP report")
    snp_result = verify_dstack_snp(evidence, snp_options)
    print("Product:", snp_result.product)
    print("Launch measurement:", snp_result.measurement)
    print("Chip id:", snp_result.chip_id)
    print("Reported TCB:", snp_result.reported_tcb)
    if snp_result.tcb_floor_enforced:
        print("TCB meets the configured minimum: True")
    else:
        print("TCB minimum: not enforced (pass --snp-min-tcb to set one)")
    if snp_result.measurement_allowed is None:
        print("Launch measurement: not compared (pass --snp-allowed-measurement to pin it)")
    else:
        print("Launch measurement is approved:", snp_result.measurement_allowed)
    print("SEV-SNP report verified: True")

    print("\n🔐 SEV-SNP report data")
    binding = check_report_data_bytes(attestation, request_nonce, snp_result.report_data)
    if not (binding["binds_address"] and binding["embeds_nonce"]):
        raise SnpVerificationError("report_data does not bind the signing address and request nonce")
    return {"tee": tee, "intel_result": None, "snp_result": snp_result}


async def verify_attestation(attestation, request_nonce, verify_model=False, snp_options=None, allowlist=None, fetch=None):
    """Verify the attestation.

    When attestation contains tls_cert_fingerprint (from include_tls_fingerprint),
    report_data[0..32] = SHA256(signing_address || fingerprint) is verified automatically.

    With an allowlist, also checks the attested images (and, for model attestations, the
    deployed compose files). Returns the list of failed allowlist checks.
    """
    print("\n🔐 Attestation")

    print("Request nonce:", request_nonce)

    if "signing_address" in attestation:
        print("\nSigning address:", attestation["signing_address"])

    cpu = await check_cpu_tee(attestation, request_nonce, snp_options)

    if verify_model:
        print("\n🔐 GPU attestation")
        check_gpu(attestation, request_nonce)

    if cpu["tee"] == "tdx":
        intel_result = cpu["intel_result"]
        compose_bound = show_compose(attestation, intel_result) is True and bool(intel_result and intel_result.get("verified") is True)
    else:
        compose_bound = show_snp_compose(attestation, cpu["snp_result"]).get("compose_matches") is True
    show_sigstore_provenance(attestation)
    actions_result = check_compose_manager_actions(attestation)

    failures = []
    if allowlist is not None:
        if compose_bound:
            failures += check_allowlist_images(allowlist, attestation)
        else:
            failures += _print_not_bound("Allowlist: images in the attested app_compose", "app_compose is not bound to the verified quote")
        if verify_model:
            failures += check_allowlist_actions_if_bound(
                allowlist, attestation.get("compose_manager_attestation"), actions_result, fetch
            )
    return failures


async def verify_gateway_tls_binding(signing_address, model, signing_algo="ecdsa", snp_options=None):
    """Gateway-only verification with TLS fingerprint binding."""
    request_nonce = secrets.token_hex(32)
    report = fetch_report(model, request_nonce, signing_algo=signing_algo, include_tls=True, signing_address=signing_address)
    gateway = report.get("gateway_attestation")

    if not gateway:
        print("No gateway_attestation in report (cannot verify TLS binding).")
        return
    if not gateway.get("tls_cert_fingerprint"):
        print(
            "TLS verification requested but gateway has no tls_cert_fingerprint "
            "(configure the gateway to include a TLS certificate fingerprint in attestation, or omit --verify-tls)."
        )
        return

    print("========================================")
    print("🔐 Gateway attestation (include_tls_fingerprint)")
    print("========================================")
    await verify_attestation(gateway, request_nonce, verify_model=False, snp_options=snp_options)


def snp_options_from_args(min_tcb=None, allowed_measurements=None):
    """Build SEV-SNP inputs from CLI values, falling back to SNP_MIN_TCB and SNP_ALLOWED_MEASUREMENTS."""
    min_tcb = min_tcb or os.environ.get("SNP_MIN_TCB")
    if not allowed_measurements and os.environ.get("SNP_ALLOWED_MEASUREMENTS"):
        allowed_measurements = [m.strip() for m in os.environ["SNP_ALLOWED_MEASUREMENTS"].split(",") if m.strip()]
    return SnpOptions(
        min_tcb=load_min_tcb(min_tcb) if min_tcb else None,
        allowed_measurements=allowed_measurements or None,
    )


async def run(args) -> None:
    allowlist_source = args.allowlist or os.environ.get("ALLOWLIST")
    allowlist = golden.load(allowlist_source) if allowlist_source else None
    failures = []
    snp_options = snp_options_from_args(args.snp_min_tcb, args.snp_allowed_measurement)
    request_nonce = secrets.token_hex(32)
    report = fetch_report(args.model, request_nonce, signing_algo="ecdsa", include_tls=args.verify_tls)

    print("========================================")
    print("🔐 Gateway attestation")
    print("========================================")
    gateway_attestation = report.get("gateway_attestation")
    if gateway_attestation:
        failures += await verify_attestation(gateway_attestation, request_nonce, verify_model=False, snp_options=snp_options, allowlist=allowlist)

    model_attestations = report.get("model_attestations", [])
    index = 0
    for model_attestation in model_attestations:
        index += 1
        print("\n\n\n========================================")
        print(f"🔐 Model attestations: (#{index})")
        print("========================================")
        failures += await verify_attestation(model_attestation, request_nonce, verify_model=True, snp_options=snp_options, allowlist=allowlist)

    # Top-level compose-manager attestation (present on model proxy responses)
    top_result = check_compose_manager_actions(report)
    if allowlist is not None and report.get("compose_manager_attestation"):
        failures += check_allowlist_actions_if_bound(allowlist, report["compose_manager_attestation"], top_result, required=False)

    if failures:
        raise golden.AllowlistError(f"{len(failures)} allowlist check(s) failed")


async def main() -> None:
    parser = argparse.ArgumentParser(description="Verify NEAR AI Cloud TEE Attestation")
    parser.add_argument("--model", default="deepseek-ai/DeepSeek-V3.1")
    parser.add_argument("--verify-tls", action="store_true", help="Fetch with include_tls_fingerprint and verify TLS fingerprint binding on gateway")
    parser.add_argument(
        "--snp-min-tcb",
        help='AMD SEV-SNP minimum TCB: JSON or a JSON file, e.g. \'{"milan":{"bootloader":4,"tee":0,"snp":22,"microcode":209}}\' (env SNP_MIN_TCB)',
    )
    parser.add_argument(
        "--snp-allowed-measurement",
        action="append",
        help="approved AMD SEV-SNP launch measurement (48-byte hex); repeatable (env SNP_ALLOWED_MEASUREMENTS, comma-separated)",
    )
    parser.add_argument(
        "--allowlist",
        help="published allowlist file (v1): a local path or an https URL; also checks images and compose files against it (env ALLOWLIST)",
    )
    args = parser.parse_args()
    try:
        await run(args)
    except (SnpVerificationError, UnsupportedTeeError, golden.AllowlistError) as e:
        print(f"\nVERIFICATION FAILED: {e}")
        raise SystemExit(1)

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
