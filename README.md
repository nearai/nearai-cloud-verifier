# NEAR AI Cloud Verifier

[Latest report](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.md) · [JSON](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.json) · [History](https://github.com/nearai/nearai-cloud-verifier/tree/reports)

Every hour the Python verifier reads `/v1/models` and checks the Gateway
and every distinct model listed with `owned_by` set to `nearai`. This covers
NEAR AI's own TEE models and excludes third-party TEE and Incognito models.
The verifier uses the NEAR AI Inference SDK v0.5.0 to check the Gateway's
TLS key binding and requires GPU evidence for models. A missing required
Gateway TLS fingerprint fails the binding check. When a report includes a
model name, it must match the requested model ID. This checks metadata
consistency only. Golden Measurements are not checked.

The JSON report records the model IDs selected for that run. If the catalog
is unavailable, invalid, or contains no matching models, the report marks
discovery as inconclusive and still shows the Gateway result.

Each observation covers only the reports returned during that run. If a
required service is temporarily unavailable, the verifier retries the same
report once when the SDK allows it. It never retries rejected evidence.
Check the observation time and staleness deadline before using a result.
An observation cannot verify an individual inference response.

- **Pass** means every returned report passed all required checks.
- **Fail** means at least one check rejected the evidence.
- **Inconclusive** means evidence was unavailable or a check could not finish
  and no check rejected the evidence.

## Run locally

From a Git checkout with Python 3.12, run the following commands.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r verifier/requirements.lock
.venv/bin/python -m verifier run
```

The command needs no API key and writes `out/report.md` and `out/report.json`
without publishing them. Use `--output` to choose another directory. The
command exits with code 0 only when discovery succeeds and every target
passes. Failed and inconclusive checks still produce both reports.

This command replaces the standalone Python and TypeScript tools.
For application integrations, see the [Inference SDK](https://github.com/nearai/inference-sdk).

## Run tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
