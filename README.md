# NEAR AI Cloud Verifier

[Latest report](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.md) · [JSON](https://github.com/nearai/nearai-cloud-verifier/blob/reports/latest.json) · [History](https://github.com/nearai/nearai-cloud-verifier/tree/reports)

The Python verifier uses the NEAR AI Inference SDK v0.5.0 to check public
attestation reports from the Gateway and selected models every hour. It
checks the Gateway's TLS key binding and requires GPU evidence for models.
Golden Measurements are not checked.

Each observation covers only the reports returned during that run. It cannot
verify an individual inference response. Check the observation time and the
staleness deadline before using a result.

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
command exits with code 0 only when every target passes. Failed and
inconclusive checks still produce both reports.

This command replaces the standalone Python and TypeScript tools.
For application integrations, see the [Inference SDK](https://github.com/nearai/inference-sdk).

## Run tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
