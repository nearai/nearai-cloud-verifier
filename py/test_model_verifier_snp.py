"""Tests for the SEV-SNP path of model_verifier. Run: python3 -m unittest discover -s py -p 'test_*.py'

Evidence is SYNTHETIC (fixtures/snp/synthetic.json, throwaway roots injected through SnpOptions).
No network access: AMD collateral comes from the injected fetch and NVIDIA's service is mocked.
"""

import asyncio
import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import model_verifier as mv
import snp_verifier as v

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "fixtures", "snp")
with open(os.path.join(FIXTURES, "synthetic.json"), encoding="utf-8") as handle:
    DATA = json.load(handle)
CTX = DATA["context"]


def options(product="milan", **kwargs):
    p = DATA["products"][product]
    fetch = lambda url: bytes.fromhex(p["crl_der"]) if url.endswith("/crl") else b""  # noqa: E731
    anchors = {product: v.anchor_from_pem(product, p["ask_pem"], p["ark_pem"])}
    return v.SnpOptions(fetch=fetch, now=CTX["now"], anchors=anchors, **kwargs)


def attestation(variant="valid", **extra):
    entry = DATA["variants"][variant]
    report = {
        "signing_address": CTX["signing_address"],
        "signing_algo": CTX["signing_algo"],
        "intel_quote": "",
        "event_log": [],
        "dstack_attestation": entry["scale"],
        "info": {"tcb_info": {"app_compose": CTX["app_compose"]}},
    }
    report.update(extra)
    return report


def run(coro):
    with redirect_stdout(io.StringIO()) as out:
        result = asyncio.run(coro)
    return result, out.getvalue()


class SelectTee(unittest.TestCase):
    def test_dstack_snp(self):
        tee, evidence = mv.select_cpu_tee(attestation())
        self.assertEqual(tee, "sev-snp")
        self.assertEqual(evidence.platform, "sev-snp")

    def test_intel_quote_only_is_tdx(self):
        self.assertEqual(mv.select_cpu_tee({"intel_quote": "abcd"}), ("tdx", "abcd"))

    def test_tdx_inside_dstack_attestation_uses_its_quote(self):
        tdx = DATA["tdx_in_dstack"]
        for encoding in ("scale", "msgpack"):
            att = {"dstack_attestation": tdx[encoding], "intel_quote": ""}
            self.assertEqual(mv.select_cpu_tee(att), ("tdx", tdx["quote_hex"]))

    def test_no_evidence_fails_closed(self):
        for att in ({}, {"intel_quote": ""}, {"intel_quote": None}, {"nvidia_payload": "{}"}):
            with self.assertRaises(v.UnsupportedTeeError):
                mv.select_cpu_tee(att)

    def test_a_present_but_invalid_dstack_attestation_does_not_fall_back_to_intel(self):
        for bad in ("", "not hex", "0009", "00", None):
            att = {"dstack_attestation": bad, "intel_quote": "abcd"}
            with self.assertRaises((v.SnpVerificationError, v.UnsupportedTeeError), msg=repr(bad)):
                mv.select_cpu_tee(att)

    def test_unknown_platform_fails_closed(self):
        scale = bytes.fromhex(DATA["variants"]["valid"]["scale"])
        att = {"dstack_attestation": (bytes([0, 1]) + scale[2:]).hex(), "intel_quote": "abcd"}
        with self.assertRaises(v.UnsupportedTeeError):
            mv.select_cpu_tee(att)


class VerifyAttestation(unittest.TestCase):
    def verify(self, att, nonce=CTX["nonce"], **kwargs):
        return run(mv.verify_attestation(att, nonce, snp_options=options(**kwargs)))[1]

    def test_valid_report_binds_signing_address_and_nonce(self):
        output = self.verify(attestation())
        self.assertIn("SEV-SNP report verified: True", output)
        self.assertIn("Report data binds signing address: True", output)
        self.assertIn("Report data embeds request nonce: True", output)
        self.assertIn("compose hash matches verified report: True", output)
        self.assertIn("TCB minimum: not enforced", output)

    def test_tls_fingerprint_binding_is_the_same_as_tdx(self):
        att = attestation("tls_binding", tls_cert_fingerprint=CTX["tls_cert_fingerprint"])
        self.assertIn("binds signing address + TLS fingerprint: True", self.verify(att))
        # The same report without the fingerprint binds a different first half.
        with self.assertRaisesRegex(v.SnpVerificationError, "report_data"):
            self.verify(attestation("tls_binding"))

    def test_wrong_nonce_or_signer_fails(self):
        with self.assertRaisesRegex(v.SnpVerificationError, "report_data"):
            self.verify(attestation(), nonce="33" * 32)
        with self.assertRaisesRegex(v.SnpVerificationError, "report_data"):
            self.verify(attestation("wrong_nonce"))
        with self.assertRaisesRegex(v.SnpVerificationError, "report_data"):
            self.verify(attestation("wrong_signing_address"))
        with self.assertRaisesRegex(v.SnpVerificationError, "report_data"):
            self.verify(attestation(signing_address="0x" + "99" * 20))

    def test_compose_must_match_the_verified_report(self):
        with self.assertRaisesRegex(v.SnpVerificationError, "app_compose"):
            self.verify(attestation(info={"tcb_info": {"app_compose": json.dumps({"docker_compose_file": "other"})}}))
        # Both a mr_config naming another compose and a report that does not bind it fail.
        with self.assertRaisesRegex(v.SnpVerificationError, "app_compose"):
            self.verify(attestation("compose_hash_mismatch"))
        # tcb_info as a JSON string is accepted like on the TDX path.
        info = {"tcb_info": json.dumps({"app_compose": CTX["app_compose"]})}
        self.assertIn("matches verified report: True", self.verify(attestation(info=info)))

    def test_rejected_evidence_raises(self):
        for name in ("debug_enabled", "bad_host_data", "tampered_report", "stack_report_data_mismatch"):
            with self.assertRaises(v.SnpVerificationError, msg=name):
                self.verify(attestation(name))

    def test_minimum_tcb_and_measurement_inputs_are_applied(self):
        floor = {"milan": {"bootloader": 4, "tee": 0, "snp": 23, "microcode": 209}}
        with self.assertRaisesRegex(v.SnpVerificationError, "below"):
            self.verify(attestation(), min_tcb=floor)
        with self.assertRaisesRegex(v.SnpVerificationError, "approved list"):
            self.verify(attestation(), allowed_measurements=["00" * 48])
        out = self.verify(attestation(), allowed_measurements=[CTX["measurement"]])
        self.assertIn("Launch measurement is approved: True", out)

    def test_gpu_evidence_is_checked_exactly_as_before(self):
        payload = {"nonce": CTX["nonce"], "evidence_list": [{"arch": "BLACKWELL"}], "arch": "BLACKWELL"}
        att = attestation(nvidia_payload=json.dumps(payload))
        claims = base64.urlsafe_b64encode(json.dumps({"x-nvidia-overall-att-result": True}).encode()).decode().rstrip("=")
        with mock.patch.object(mv, "fetch_nvidia_verification", return_value=[["JWT", f"h.{claims}.s"]]) as nras:
            output = run(mv.verify_attestation(att, CTX["nonce"], verify_model=True, snp_options=options()))[1]
        nras.assert_called_once_with(payload)
        self.assertIn("GPU payload nonce matches request_nonce: True", output)
        self.assertIn("NVIDIA attestation verdict: True", output)

    def test_report_without_cpu_evidence_fails_closed(self):
        att = attestation()
        del att["dstack_attestation"]
        with self.assertRaises(v.UnsupportedTeeError):
            self.verify(att)


class CliInputs(unittest.TestCase):
    def test_min_tcb_inline_json_and_file(self):
        floor = {"milan": {"snp": 20}}
        self.assertEqual(v.load_min_tcb(json.dumps(floor)), floor)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "floor.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(floor, handle)
            self.assertEqual(v.load_min_tcb(path), floor)
        with self.assertRaises(v.SnpVerificationError):
            v.load_min_tcb("{not json")

    def test_environment_fallbacks(self):
        env = {"SNP_MIN_TCB": '{"milan":{"snp":1}}', "SNP_ALLOWED_MEASUREMENTS": "aa, bb"}
        with mock.patch.dict(os.environ, env):
            opts = mv.snp_options_from_args()
        self.assertEqual(opts.min_tcb, {"milan": {"snp": 1}})
        self.assertEqual(opts.allowed_measurements, ["aa", "bb"])
        with mock.patch.dict(os.environ, {}, clear=True):
            opts = mv.snp_options_from_args()
        self.assertIsNone(opts.min_tcb)
        self.assertIsNone(opts.allowed_measurements)

    def test_chat_verifier_forwards_env_snp_options(self):
        import chat_verifier as cv

        captured = {}

        async def fake_check_cpu_tee(att, nonce, snp_options=None):
            captured["snp_options"] = snp_options
            return {"tee": "sev-snp", "intel_result": None, "snp_result": None}

        env = {"SNP_MIN_TCB": '{"milan":{"snp":23}}', "SNP_ALLOWED_MEASUREMENTS": "aa,bb"}
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(cv, "check_cpu_tee", side_effect=fake_check_cpu_tee),
            mock.patch.object(cv, "check_gpu"),
            mock.patch.object(cv, "show_sigstore_provenance"),
        ):
            asyncio.run(cv.check_attestation("0x00", {}, "00" * 32))
        self.assertEqual(captured["snp_options"].min_tcb, {"milan": {"snp": 23}})
        self.assertEqual(captured["snp_options"].allowed_measurements, ["aa", "bb"])


if __name__ == "__main__":
    unittest.main()
