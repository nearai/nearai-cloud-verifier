# SEV-SNP test fixtures

Used by `py/test_snp_verifier.py`, `py/test_model_verifier_snp.py`, `ts/snp_verifier.test.ts` and
`ts/model_verifier_snp.test.ts`. No test fetches anything from AMD.

## Real AMD evidence (AMD EPYC Milan)

| File | What it is |
| --- | --- |
| `dstack-sev-snp-attestation.json` | A dstack SEV-SNP attestation (SCALE V0, hex) that carries its ASK and VCEK. |
| `sev_snp_attestation.bin` | A dstack SEV-SNP attestation (SCALE V0) without certificates, captured with `report_data` = `attest-test-fixture-2026`. |
| `sev_snp_ask.pem`, `sev_snp_vcek.pem` | The ASK and VCEK that AMD KDS issued for `sev_snp_attestation.bin`. |
| `amd-milan.crl` | AMD's Milan ASK revocation list (DER), valid 2026-10-27 to 2026-12-09. Tests pass a fixed clock inside that window. |
| `milan_cert_chain.pem`, `genoa_cert_chain.pem`, `turin_cert_chain.pem` | AMD's published ASK + ARK per product. These are the roots pinned in `py/snp_roots.py` and `ts/snp_roots.ts`; the tests check the two copies against these files and against pinned ARK fingerprints. |

The two attestations, `sev_snp_ask.pem` and `sev_snp_vcek.pem` are test fixtures of the open-source
dstack project (https://github.com/Dstack-TEE/dstack, Apache-2.0), copied unmodified.

## Synthetic evidence

`synthetic.json` is SYNTHETIC. `generate_synthetic.py` builds it with throwaway keys, so its
"ARK" and "ASK" are not AMD's and the pinned roots never accept them; tests inject them. It
covers what real evidence cannot: each policy bit, a VCEK for another chip or TCB, a revoked ASK,
a stale CRL, a tampered report, `report_data` that binds a different nonce or signer, the Turin
TCB layout, the certificate-table form and the MessagePack encodings. The TDX entries use
filler bytes in place of a quote; only the framing is tested.

Regenerate with `python3 fixtures/snp/generate_synthetic.py` (needs `cryptography`). The output
changes on every run because the keys are random; commit it only when the generator changes.
