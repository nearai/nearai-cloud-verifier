"""The public report format, shared by the collector and publisher."""

import json
import re
from collections import Counter
from datetime import UTC, datetime, timedelta

SDK_VERSION = "0.6.0"
REPORT_LIFETIME = timedelta(days=1, hours=1)
POLICY_VERSION = 1
GATEWAY = "Gateway"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Only these outcomes may cross the publication boundary.
FAILURES = {"rejected", "missing_gpu", "binding_mismatch", "model_mismatch"}
INCOMPLETE = {"timeout", "unavailable", "no_reports", "check_error"}
CATALOG_ERRORS = {"unavailable", "invalid_catalog", "no_models"}
STATUS_LABELS = {"Pass": "✅ Pass", "Fail": "❌ Fail", "Inconclusive": "⚠️ Inconclusive"}
REASONS = {
    "rejected": "Evidence rejected",
    "missing_gpu": "Missing GPU evidence",
    "binding_mismatch": "Binding mismatch",
    "model_mismatch": "Model name mismatch",
    "timeout": "Verification timed out",
    "unavailable": "Required data unavailable",
    "no_reports": "No reports returned",
    "check_error": "Check could not finish",
    "invalid_catalog": "Invalid model catalog",
    "no_models": "No matching models",
}


def valid_model_id(value):
    """Model IDs appear in public Markdown and must fit on one line."""
    return (
        isinstance(value, str)
        and value != GATEWAY
        and len(value) <= 256
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", value) is not None
        and "//" not in value
    )


def verified_hardware(target, outcome, cpu):
    """Only a fully verified report can contribute hardware to the summary."""
    if outcome != "verified":
        if cpu is not None:
            raise ValueError("Unexpected hardware for an unverified report")
        return None
    if target == GATEWAY and cpu == "tdx":
        return {"cpu_tee": cpu, "tls_binding": "verified"}
    if target != GATEWAY and cpu in ("tdx", "sev-snp"):
        return {"cpu_tee": cpu, "gpu": "nras"}
    raise ValueError("Invalid CPU evidence")


def result(target, reports, error=None, *, cpu_tees=None):
    if target != GATEWAY and not valid_model_id(target):
        raise ValueError("Invalid target")
    if not isinstance(reports, list):
        raise TypeError("Invalid report list")
    if target == GATEWAY and len(reports) > 1:
        raise ValueError("Unexpected Gateway report count")
    if reports:
        if error is not None or set(reports) - ({"verified"} | FAILURES | INCOMPLETE):
            raise ValueError("Invalid report outcomes")
    elif error not in FAILURES | INCOMPLETE:
        raise ValueError("Missing target outcome")

    if cpu_tees is None:
        cpu_tees = [None] * len(reports)
    hardware = [
        verified_hardware(target, outcome, cpu)
        for outcome, cpu in zip(reports, cpu_tees, strict=True)
    ]
    outcomes = set(reports) if reports else {error}

    return {
        "target": target,
        "status": status_for(outcomes & FAILURES, outcomes & INCOMPLETE),
        "passed": reports.count("verified"),
        "total": len(reports),
        "reports": reports,
        "hardware": hardware,
        "error": error,
    }


def status_for(failed, incomplete):
    if failed:
        return "Fail"
    if incomplete:
        return "Inconclusive"
    return "Pass"


def summarize(targets, catalog_error):
    checks = Counter()
    model_cpus = Counter()
    for row in targets:
        checks.update(row["reports"] or [row["error"]])
        if row["target"] != GATEWAY:
            model_cpus.update(h["cpu_tee"] for h in row["hardware"] if h)

    failed = sum(checks[code] for code in FAILURES)
    incomplete = sum(checks[code] for code in INCOMPLETE) + int(
        catalog_error is not None
    )
    return {
        "status": status_for(failed, incomplete),
        "models": len(targets) - 1,
        "reports_verified": checks["verified"],
        "reports_returned": sum(row["total"] for row in targets),
        "failed_checks": failed,
        "inconclusive_checks": incomplete,
        "model_cpu_tees": dict(model_cpus),
        "gpu_verified": model_cpus.total(),
    }


def observation(started, revision, models, targets, catalog_error=None):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid verifier revision")
    if not isinstance(models, list) or not all(map(valid_model_id, models)):
        raise ValueError("Invalid model list")
    if models:
        if models != sorted(set(models)) or catalog_error is not None:
            raise ValueError("Invalid model catalog")
    elif catalog_error not in CATALOG_ERRORS:
        raise ValueError("Missing model catalog outcome")
    if [row["target"] for row in targets] != [GATEWAY, *models]:
        raise ValueError("Unexpected target list")
    return {
        "schema": 1,
        "policy": POLICY_VERSION,
        "observed_at": started.strftime(TIME_FORMAT),
        "stale_after": (started + REPORT_LIFETIME).strftime(TIME_FORMAT),
        "revision": revision,
        "sdk": SDK_VERSION,
        "golden_measurements": "Not checked",
        "summary": summarize(targets, catalog_error),
        "catalog": {"models": models, "error": catalog_error},
        "targets": targets,
    }


def validate(data, revision):
    """Recompute all derived fields before accepting data from the read-only job."""
    started = datetime.strptime(data["observed_at"], TIME_FORMAT).replace(tzinfo=UTC)
    rows = []
    for row in data["targets"]:
        cpus = [h["cpu_tee"] if h is not None else None for h in row["hardware"]]
        rows.append(result(row["target"], row["reports"], row["error"], cpu_tees=cpus))
    catalog = data["catalog"]
    expected = observation(started, revision, catalog["models"], rows, catalog["error"])
    if json.dumps(data, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Unexpected report fields or values")
    return expected


def hardware_cells(row):
    verified = [item for item in row["hardware"] if item]
    if row["target"] == GATEWAY:
        if verified:
            return "TDX", "—", "✅ Bound"
        return "Unverified", "—", "Unverified"
    if not verified:
        gpu = "Missing" if "missing_gpu" in row["reports"] else "Unverified"
        return "Unverified", gpu, "—"

    counts = Counter(item["cpu_tee"] for item in verified)
    if len(counts) == 1 and row["status"] == "Pass":
        return next(iter(counts)).upper(), "NRAS", "—"

    cpus = " · ".join(f"{cpu.upper()} ×{n}" for cpu, n in sorted(counts.items()))
    gpu = "NRAS" if row["status"] == "Pass" else f"NRAS ×{len(verified)}"
    return cpus, gpu, "—"


def markdown(data):
    summary = data["summary"]
    counts = summary["model_cpu_tees"]
    attention = []
    if error := data["catalog"]["error"]:
        attention.append(f"- **Model discovery** — {REASONS[error]}")

    overview = " · ".join(
        [
            f"**{STATUS_LABELS[summary['status']]}**",
            f"Models **{summary['models']}**",
            f"Reports verified **{summary['reports_verified']}/{summary['reports_returned']}**",
            f"Failed checks **{summary['failed_checks']}**",
            f"Inconclusive checks **{summary['inconclusive_checks']}**",
        ]
    )
    lines = [
        "# NEAR AI Cloud verification",
        "",
        overview,
        "",
        f"Observed at {data['observed_at']} · Stale after {data['stale_after']}",
        "",
        "## Verification results",
        "",
        "| Target | CPU TEE | GPU | TLS binding | Reports | Status |",
        "| --- | --- | --- | --- | ---: | --- |",
    ]
    for row in data["targets"]:
        cpu, gpu, tls = hardware_cells(row)
        lines.append(
            f"| {row['target']} | {cpu} | {gpu} | {tls} | "
            f"{row['passed']}/{row['total']} | {STATUS_LABELS[row['status']]} |"
        )
        for code, count in Counter(row["reports"] or [row["error"]]).items():
            if code != "verified":
                suffix = f" ×{count}" if count > 1 else ""
                attention.append(f"- **{row['target']}** — {REASONS[code]}{suffix}")

    if attention:
        lines.extend(["", "## Checks needing attention", "", *attention])

    lines.extend(
        [
            "",
            "## Coverage",
            "",
            (
                f"Verified model reports · TDX **{counts.get('tdx', 0)}** · "
                f"SEV-SNP **{counts.get('sev-snp', 0)}** · GPU **{summary['gpu_verified']}**"
            ),
            "",
            "Report counts show verified / returned. Hardware labels cover verified reports only.",
            "A dash means the check does not apply.",
            "",
            f"Golden Measurements · {data['golden_measurements']}",
            "",
            f"Verifier `{data['revision']}` · SDK {data['sdk']} · Policy {data['policy']}",
        ]
    )
    return "\n".join(lines) + "\n"


def render(data):
    return {
        "report.json": json.dumps(data, indent=2) + "\n",
        "report.md": markdown(data),
    }
