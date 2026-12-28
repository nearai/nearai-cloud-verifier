# NEAR AI Cloud Verifier

This repository keeps a public, daily record of attestation checks for the
NEAR AI Cloud Gateway and NEAR AI's own models running in trusted execution
environments (TEEs). Attestation provides hardware-signed evidence about the
environment where a service runs. You can check a model's latest result,
compare it with earlier runs, or run the verifier yourself without an API
key or a prompt.

## Read the reports

The workflow is scheduled for 03:17 UTC each day and can also run manually.
The `reports` branch stores a dated copy of each published run.

- [Latest report](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.md) shows the Gateway and each model, including how many returned reports passed.
- [Latest JSON](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.json) provides the model list, individual outcomes, timestamps, and verifier revision for automated checks.
- [Report history](https://github.com/nearai/nearai-cloud-verifier/tree/reports) lets you compare runs by date and see when a result changed.

Check the observation time first. Daily reports become stale 25 hours after
the run starts, allowing an hour for scheduling delays. A gap in the history
means there is no new observation.

The summary counts verified reports across the Gateway and all models.
Each failed or inconclusive report counts once. A target that returns no
reports counts as one unsuccessful check. Incomplete model discovery adds
one inconclusive check. Any failure takes precedence over incomplete checks.

The table shows CPU TEE types, GPU attestation (NRAS), and Gateway TLS
binding. Only verified reports contribute hardware labels. Counts beside
the labels show how many reports verified on each platform for mixed or
partially verified batches. A dash means the check does not apply.
In JSON, each target's `hardware` entries align with its `reports` entries.
Unverified reports have a null hardware entry.

- **Pass** means every returned report passed all required checks.
- **Fail** means at least one check rejected the evidence.
- **Inconclusive** means evidence was unavailable or a check could not finish
  and no check rejected the evidence.

## What the verifier checks

Each run reads `/v1/models` and checks every distinct model with `owned_by`
set to `nearai`. This excludes third-party TEE and Incognito models. If the
catalog is unavailable, invalid, or contains no matching models, the report
marks discovery as inconclusive and still shows the Gateway result.

The verifier uses the [NEAR AI Inference SDK](https://docs.near.ai/cloud/inference-sdk)
v0.6.0 ([source](https://github.com/nearai/inference-sdk)).

| Target | Required checks |
| --- | --- |
| [Gateway](https://docs.near.ai/cloud/verification/cloud-api/gateway-attestation) | Verify the TDX quote and match the attested TLS key to the live connection. A missing fingerprint fails the check. |
| [Model service](https://docs.near.ai/cloud/verification/cloud-api/model-attestations) | Verify TDX or SEV-SNP evidence, depending on the CPU. Every model report also requires GPU attestation. |

If a report includes a model name, it must match the requested model ID.
This checks metadata consistency only. If a required service is temporarily
unavailable, the verifier retries the same report once when the SDK allows
it. It never retries rejected evidence.

For SEV-SNP reports, the verifier requests certificates and revocation data
directly from AMD first. If the SDK reports a retryable retrieval failure,
the verifier uses the NEAR AI Cloud proxy for that report's single retry.
The SDK verifies the same evidence locally with either source.

Each result covers only the evidence returned during that run. The verifier
does not check Golden Measurements or verify individual inference responses.
Read the [verification guide](https://docs.near.ai/cloud/verification) to understand
the evidence, or [verify a response with the SDK](https://docs.near.ai/cloud/verification/verify-with-sdk)
in your application.

## Run locally

From a Git checkout with Python 3.12, run the following commands.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r verifier/requirements.lock
.venv/bin/python -m verifier run
```

The command needs no API key and writes `out/report.md` and `out/report.json`
without publishing them. Use `--output` to choose another directory. The
command exits with code 0 only when discovery succeeds and every target
passes. Failed and inconclusive checks still produce both reports.

Add `--diagnostics` to write `diagnostics.log` in the output directory.
It records fetch and verification attempts, elapsed times, retries, and
outcomes for each target. Timeouts indicate whether the SDK reported a
timeout or the target reached its shared 120-second deadline. The workflow
shows these diagnostics in the job log and keeps them out of the report archive.

This command replaces the standalone Python and TypeScript tools.

## Run tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
