"""The public report format, shared by the collector and publisher."""

import json
import re
from datetime import UTC, datetime, timedelta

SDK_VERSION = "0.5.0"
POLICY_VERSION = 1
GATEWAY = "Gateway"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Only these outcomes may cross the publication boundary.
FAILURES = {"rejected", "missing_gpu", "binding_mismatch", "model_mismatch"}
INCOMPLETE = {"timeout", "unavailable", "no_reports", "check_error"}
CATALOG_ERRORS = {"unavailable", "invalid_catalog", "no_models"}


def valid_model_id(value):
    """Model IDs appear in public Markdown and must fit on one line."""
    return (
        isinstance(value, str)
        and value != GATEWAY
        and len(value) <= 256
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", value) is not None
        and "//" not in value
    )


def result(target, reports, error=None):
    if target != GATEWAY and not valid_model_id(target):
        raise ValueError("Invalid target")
    if not isinstance(reports, list):
        raise TypeError("Invalid report list")
    if reports:
        if error is not None or set(reports) - ({"verified"} | FAILURES | INCOMPLETE):
            raise ValueError("Invalid report outcomes")
    elif error not in FAILURES | INCOMPLETE:
        raise ValueError("Missing target outcome")

    outcomes = set(reports) if reports else {error}
    if outcomes & FAILURES:
        status = "Fail"
    elif outcomes & INCOMPLETE:
        status = "Inconclusive"
    else:
        status = "Pass"

    return {
        "target": target,
        "status": status,
        "passed": reports.count("verified"),
        "total": len(reports),
        "reports": reports,
        "error": error,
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
        "stale_after": (started + timedelta(hours=2)).strftime(TIME_FORMAT),
        "revision": revision,
        "sdk": SDK_VERSION,
        "golden_measurements": "Not checked",
        "catalog": {"models": models, "error": catalog_error},
        "targets": targets,
    }


def validate(data, revision):
    """Recompute all derived fields before accepting data from the read-only job."""
    started = datetime.strptime(data["observed_at"], TIME_FORMAT).replace(tzinfo=UTC)
    rows = [result(r["target"], r["reports"], r["error"]) for r in data["targets"]]
    catalog = data["catalog"]
    expected = observation(started, revision, catalog["models"], rows, catalog["error"])
    if json.dumps(data, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Unexpected report fields or values")
    return expected


def markdown(data):
    catalog = data["catalog"]
    coverage = f"NEAR AI TEE models checked · {len(catalog['models'])}"
    if catalog["error"]:
        coverage = f"Model discovery · Inconclusive ({catalog['error']})"

    lines = [
        "# NEAR AI Cloud verification",
        "",
        f"Observed at {data['observed_at']} · Stale after {data['stale_after']}",
        "",
        coverage,
        "",
        "| Target | Result | Passed / returned | Report outcomes |",
        "| --- | --- | --- | --- |",
    ]
    for row in data["targets"]:
        outcomes = ", ".join(row["reports"]) or row["error"]
        lines.append(
            f"| {row['target']} | {row['status']} | {row['passed']}/{row['total']} | {outcomes} |"
        )

    lines.extend(
        [
            "",
            "Gateway checks include TLS key binding. Model checks require GPU evidence.",
            "Reported model names, when present, must match the requested model ID.",
            f"Golden Measurements · {data['golden_measurements']}",
            "",
            "Each result covers only the reports returned during this observation.",
            "A failed check takes precedence over incomplete checks.",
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
