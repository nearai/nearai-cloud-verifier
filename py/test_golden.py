"""Offline tests for golden.py and the allowlist checks in model_verifier.

All values are made up. Run: python3 -m unittest discover -s py -p 'test_*.py'
"""

import asyncio
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from unittest import mock

import golden
import model_verifier as mv

NOW = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
D1 = "sha256:" + "11" * 32
D2 = "sha256:" + "22" * 32
D3 = "sha256:" + "33" * 32
REPO = "https://github.com/example-org/example-repo"
COMMIT = "ab" * 20
YAML = f"services:\n  a:\n    image: docker.io/Example/App:v1@{D1}\n  b:\n    image: \"other/tool@{D2}\"\n"
YAML_HASH = sha256(YAML.encode()).hexdigest()
OS_HASH = "cd" * 32
MR = {"mrtd": "a1" * 48, "rtmr0": "a2" * 48, "rtmr1": "a3" * 48, "rtmr2": "a4" * 48}
PAST, FUTURE = "2029-01-01T00:00:00Z", "2031-01-01T00:00:00Z"


def image_entry(**kw):
    return {"upstream": True, "valid_from": PAST, **kw}


def data():
    return {
        "schema_version": 1,
        "images": {
            "example/app": {D1: image_entry()},
            "other/tool": {D2: image_entry()},
            "later/img": {D1: image_entry(valid_from=FUTURE)},
            "gone/img": {D1: image_entry(revoked_at="2029-06-01T00:00:00Z")},
        },
        "compose_files": {YAML_HASH: {"repo": REPO, "commit": COMMIT, "path": "dir/stack.yaml", "valid_from": PAST}},
        "os_images": {
            OS_HASH: {
                "id": "os:test", "kind": "inference", "archive": "https://example.com/os.tar", "computed_with": "tool",
                "shapes": [{"vm_config": {}, **MR}], "valid_from": PAST,
            }
        },
        "keys": {"kms_root_k256": "00", "accepted_mr_kms": [], "app_ids": {"cloud_api": "aa" * 20, "inference": "bb" * 20}},
    }


def allowlist(d=None):
    return golden.Allowlist(d or data(), NOW)


def quiet(fn, *args, **kwargs):
    with redirect_stdout(io.StringIO()) as out:
        result = fn(*args, **kwargs)
    return result, out.getvalue()


class Canonical(unittest.TestCase):
    def test_cases(self):
        cases = {
            "docker.io/nearaidev/vllm:v1@sha256:abc": "nearaidev/vllm",
            "docker.io/library/Ubuntu:22.04": "ubuntu",
            "NearAIDev/App": "nearaidev/app",
            "docker.io/nearaidev/app": "nearaidev/app",
            "registry.example.com:5000/team/app:1.0": "registry.example.com:5000/team/app",
            "registry.example.com:5000/team/app": "registry.example.com:5000/team/app",
            "nginx@sha256:abc": "nginx",
        }
        for ref, want in cases.items():
            self.assertEqual(golden.canonical_image_name(ref), want, ref)


class Acceptance(unittest.TestCase):
    def test_rule(self):
        t = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        self.assertTrue(golden.is_accepted({"valid_from": t(NOW)}, NOW))  # equality
        self.assertFalse(golden.is_accepted({"valid_from": t(NOW + timedelta(seconds=1))}, NOW))
        self.assertEqual(golden.entry_status({"valid_from": FUTURE}, NOW), golden.NOT_YET_VALID)
        self.assertEqual(golden.entry_status({"valid_from": PAST, "revoked_at": t(NOW)}, NOW), golden.REVOKED)  # equality revokes
        self.assertEqual(golden.entry_status({"valid_from": PAST, "revoked_at": t(NOW + timedelta(seconds=1))}, NOW), golden.ACCEPTED)

    def test_bad_times(self):
        for bad in ("2030-01-01", "2030-01-01T00:00:00+00:00", 5):
            with self.assertRaises(golden.AllowlistError):
                golden.parse_time(bad)
        with self.assertRaises(golden.AllowlistError):
            golden.entry_status({}, NOW)


class Extraction(unittest.TestCase):
    def test_extract(self):
        self.assertEqual(golden.extract_image_refs(YAML), [("example/app", D1), ("other/tool", D2)])

    def test_dedup_and_ignore_non_digest(self):
        text = f"image: a/b@{D1}\nimage: a/b:v2@{D1}\nimage: a/c:latest\nimage: a/d@sha256:short"
        self.assertEqual(golden.extract_image_refs(text), [("a/b", D1)])


class Lookups(unittest.TestCase):
    def test_image_kinds(self):
        al = allowlist()
        self.assertEqual(al.image("docker.io/Example/App:v1", D1).status, golden.ACCEPTED)
        self.assertEqual(al.image(f"example/app:v1@{D1}").status, golden.ACCEPTED)
        self.assertEqual(al.image("example/app", D3).status, golden.NOT_LISTED)
        self.assertEqual(al.image("unknown/img", D1).status, golden.NOT_LISTED)
        later = al.image("later/img", D1)
        self.assertEqual(later.status, golden.NOT_YET_VALID)
        self.assertIn(FUTURE, later.message())
        self.assertEqual(al.image("gone/img", D1).status, golden.REVOKED)

    def test_compose_and_os(self):
        al = allowlist()
        self.assertTrue(al.compose_file(YAML_HASH).accepted)
        self.assertEqual(al.compose_file("00" * 32).status, golden.NOT_LISTED)
        self.assertTrue(al.os_image(OS_HASH).accepted)
        self.assertEqual(al.os_image("00" * 32).status, golden.NOT_LISTED)

    def test_os_image_registers_and_kind(self):
        al = allowlist()
        args = (OS_HASH, MR["mrtd"], MR["rtmr0"], MR["rtmr1"], MR["rtmr2"])
        self.assertTrue(al.check_os_image("inference", *args).accepted)
        self.assertEqual(al.check_os_image("cloud_api", *args).status, golden.MISMATCH)
        bad = (OS_HASH, MR["mrtd"], MR["rtmr0"], MR["rtmr1"], "ff" * 48)
        self.assertEqual(al.check_os_image("inference", *bad).status, golden.MISMATCH)

    def test_app_id(self):
        al = allowlist()
        self.assertTrue(al.check_app_id("inference", "0x" + "BB" * 20).accepted)
        self.assertEqual(al.check_app_id("cloud_api", "bb" * 20).status, golden.MISMATCH)
        self.assertEqual(al.check_app_id("other", "bb" * 20).status, golden.NOT_LISTED)


class Loading(unittest.TestCase):
    def write(self, content):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = os.path.join(directory.name, "list.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_path_and_url(self):
        self.assertTrue(golden.load(self.write(json.dumps(data())), NOW).compose_file(YAML_HASH).accepted)
        fake = lambda url: json.dumps(data()).encode()  # noqa: E731
        self.assertTrue(golden.load("https://example.com/list.json", NOW, get=fake).os_image(OS_HASH).accepted)

    def test_errors(self):
        bad = {**data(), "schema_version": 2}
        missing = {k: v for k, v in data().items() if k != "os_images"}
        for content in ("not json", "[]", json.dumps(bad), json.dumps(missing)):
            with self.assertRaises(golden.AllowlistError):
                golden.load(self.write(content))
        with self.assertRaises(golden.AllowlistError):
            golden.load("/nonexistent/list.json")
        with self.assertRaises(golden.AllowlistError):
            golden.load("ftp://example.com/list.json")


def tcb(compose_text):
    return {"info": {"tcb_info": {"app_compose": json.dumps({"docker_compose_file": compose_text})}}}


def cm(**action):
    base = {"action": "compose_up", "file": "dir/stack.yaml", "commit": COMMIT, "file_sha256": YAML_HASH}
    return {"actions": [{"action": "compose_down"}, {**base, **action}]}


class GatewayCompose(unittest.TestCase):
    def test_all_listed(self):
        failures, out = quiet(mv.check_allowlist_images, allowlist(), tcb(YAML))
        self.assertEqual(failures, [])
        self.assertIn("✓ image example/app@" + D1 + ": accepted", out)

    def test_unlisted_and_revoked(self):
        text = YAML + f"  c:\n    image: new/img@{D3}\n  d:\n    image: gone/img@{D1}\n"
        failures, out = quiet(mv.check_allowlist_images, allowlist(), tcb(text))
        self.assertEqual(len(failures), 2)
        self.assertIn("not listed", failures[0])
        self.assertIn("revoked", failures[1])
        self.assertIn("✗", out)

    def test_missing_compose_fails(self):
        failures, _ = quiet(mv.check_allowlist_images, allowlist(), {"info": {}})
        self.assertEqual(len(failures), 1)


class ComposeUp(unittest.TestCase):
    def run_check(self, cm_value, fetch, d=None, required=True):
        return quiet(mv.check_allowlist_compose_up, allowlist(d), cm_value, fetch, required)

    def test_ok_and_url(self):
        urls = []
        def fetch(url):
            urls.append(url)
            return YAML.encode()
        failures, _ = self.run_check(cm(), fetch)
        self.assertEqual(failures, [])
        self.assertEqual(urls, [f"https://raw.githubusercontent.com/example-org/example-repo/{COMMIT}/dir/stack.yaml"])

    def test_json_string_form(self):
        failures, _ = self.run_check(json.dumps(cm()), lambda url: YAML.encode())
        self.assertEqual(failures, [])

    def test_hash_mismatch(self):
        failures, _ = self.run_check(cm(), lambda url: (YAML + "# edited\n").encode())
        self.assertEqual(len(failures), 1)
        self.assertIn("different value", failures[0])

    def test_unlisted_file_hash_is_not_fetched(self):
        fetch = mock.Mock()
        failures, _ = self.run_check(cm(file_sha256="00" * 32), fetch)
        self.assertEqual(len(failures), 1)
        self.assertIn("not listed", failures[0])
        fetch.assert_not_called()

    def test_unlisted_image_in_yaml(self):
        text = YAML + f"  c:\n    image: new/img@{D3}\n"
        d = data()
        d["compose_files"] = {sha256(text.encode()).hexdigest(): d["compose_files"][YAML_HASH]}
        failures, _ = self.run_check(cm(file_sha256=sha256(text.encode()).hexdigest()), lambda url: text.encode(), d)
        self.assertEqual(len(failures), 1)
        self.assertIn("new/img", failures[0])

    def test_older_actions_for_the_same_file_are_ignored(self):
        old = dict(cm()["actions"][1], file_sha256="00" * 32)
        failures, _ = self.run_check({"actions": [old, cm()["actions"][1]]}, lambda url: YAML.encode())
        self.assertEqual(failures, [])

    def test_two_files_both_checked(self):
        other = "services:\n  c:\n    image: other/tool@" + D2 + "\n"
        other_hash = sha256(other.encode()).hexdigest()
        d = data()
        d["compose_files"][other_hash] = d["compose_files"][YAML_HASH]
        value = {"actions": [cm()["actions"][1], dict(cm()["actions"][1], file="dir/two.yaml", file_sha256=other_hash)]}
        urls = []
        def fetch(url):
            urls.append(url)
            return other.encode() if url.endswith("two.yaml") else YAML.encode()
        failures, out = self.run_check(value, fetch, d)
        self.assertEqual(failures, [])
        self.assertEqual(len(urls), 2)
        self.assertIn("compose file dir/stack.yaml", out)
        self.assertIn("compose file dir/two.yaml", out)

    def test_file_brought_down_is_not_checked(self):
        fetch = mock.Mock()
        value = {"actions": [cm()["actions"][1], {"action": "compose_down", "file": "dir/stack.yaml"}]}
        failures, _ = self.run_check(value, fetch)
        fetch.assert_not_called()
        self.assertEqual(len(failures), 1)  # nothing deployed, and the check is required
        self.assertEqual(self.run_check(value, fetch, required=False)[0], [])

    def test_down_for_one_file_leaves_the_other_checked(self):
        two = dict(cm()["actions"][1], file="dir/two.yaml", file_sha256="00" * 32)
        value = {"actions": [two, cm()["actions"][1], {"action": "compose_down", "file": "dir/two.yaml"}]}
        failures, _ = self.run_check(value, lambda url: YAML.encode())
        self.assertEqual(failures, [])

    def test_reup_with_newer_hash_checks_only_the_newest(self):
        new_text = YAML + "# v2\n"
        new_hash = sha256(new_text.encode()).hexdigest()
        d = data()
        d["compose_files"][new_hash] = d["compose_files"][YAML_HASH]
        d["compose_files"].pop(YAML_HASH)  # the older hash is no longer listed: must not matter
        value = {"actions": [cm()["actions"][1], {"action": "compose_down", "file": "dir/stack.yaml"},
                             dict(cm()["actions"][1], file_sha256=new_hash)]}
        urls = []
        def fetch(url):
            urls.append(url)
            return new_text.encode()
        failures, _ = self.run_check(value, fetch, d)
        self.assertEqual(failures, [])
        self.assertEqual(len(urls), 1)

    def test_compose_up_without_hash_or_commit_is_a_failure(self):
        for missing in ("file_sha256", "commit"):
            action = {k: v for k, v in cm()["actions"][1].items() if k != missing}
            fetch = mock.Mock()
            failures, _ = self.run_check({"actions": [action]}, fetch)
            self.assertEqual(len(failures), 1, missing)
            self.assertIn("cannot be verified", failures[0])
            fetch.assert_not_called()

    def test_compose_up_without_file_name_is_a_failure(self):
        action = {"action": "compose_up", "commit": COMMIT, "file_sha256": YAML_HASH}
        self.assertEqual(len(self.run_check({"actions": [action]}, None)[0]), 1)

    def test_missing_action(self):
        self.assertEqual(len(self.run_check({"actions": []}, None)[0]), 1)
        self.assertEqual(self.run_check(None, None, required=False)[0], [])

    def test_bad_path_not_fetched(self):
        fetch = mock.Mock()
        failures, _ = self.run_check(cm(file="../x.yaml"), fetch)
        self.assertEqual(len(failures), 1)
        fetch.assert_not_called()


class ManagerImage(unittest.TestCase):
    def check(self, actions):
        return quiet(mv.check_allowlist_manager_image, allowlist(), {"actions": actions})

    def test_accepted_uses_the_last_started_action(self):
        old = {"action": "compose_manager_started", "image": f"unknown/mgr@{D3}"}
        new = {"action": "compose_manager_started", "image": f"docker.io/Other/Tool:v2@{D2}"}
        failures, out = self.check([old, {"action": "compose_down", "file": "x"}, new])
        self.assertEqual(failures, [])
        self.assertIn("compose-manager image", out)

    def test_not_listed(self):
        failures, _ = self.check([{"action": "compose_manager_started", "image": f"unknown/mgr@{D3}"}])
        self.assertEqual(len(failures), 1)
        self.assertIn("not listed", failures[0])

    def test_missing_image_and_absent_action(self):
        self.assertEqual(len(self.check([{"action": "compose_manager_started"}])[0]), 1)
        self.assertEqual(self.check([{"action": "compose_down", "file": "x"}])[0], [])


class Hooks(unittest.TestCase):
    def test_hooks_print_and_return(self):
        failures, out = quiet(mv.check_allowlist_os_image, allowlist(), "inference", OS_HASH, *MR.values())
        self.assertEqual(failures, [])
        self.assertIn("Allowlist: OS image", out)
        failures, _ = quiet(mv.check_allowlist_app_id, allowlist(), "inference", "00" * 20)
        self.assertEqual(len(failures), 1)


def app_compose_text(compose_text=YAML):
    return json.dumps({"docker_compose_file": compose_text})


def bound_cm(actions=None, **overrides):
    """A compose-manager attestation whose actions hash and report data are consistent."""
    actions = actions if actions is not None else cm()["actions"]
    canonical = json.dumps(actions, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = sha256(canonical.encode()).hexdigest()
    value = {"actions": actions, "actions_hash": digest, "report_data": digest + "00" * 32}
    value.update(overrides)
    return value


def quote_for(compose_text=YAML, verified=True, mrconfig=None):
    mr = mrconfig if mrconfig is not None else "01" + sha256(app_compose_text(compose_text).encode()).hexdigest() + "00" * 15
    return {"quote": {"body": {"reportdata": "", "mrconfig": mr}}, "verified": verified}


class Wiring(unittest.TestCase):
    def verify(self, tee="tdx", attestation=None, intel_result=None, snp_result=None, **kwargs):
        att = attestation or {**tcb(YAML), "compose_manager_attestation": bound_cm()}
        if attestation is None:
            att["info"]["tcb_info"]["app_compose"] = app_compose_text()
        async def cpu(*a, **k):
            return {"tee": tee, "intel_result": intel_result or quote_for(), "snp_result": snp_result}
        with (
            mock.patch.object(mv, "check_cpu_tee", side_effect=cpu),
            mock.patch.object(mv, "check_gpu"),
            mock.patch.object(mv, "show_sigstore_provenance"),
        ):
            with redirect_stdout(io.StringIO()) as out:
                result = asyncio.run(mv.verify_attestation(att, "00", verify_model=True, **kwargs))
        return result, out.getvalue()

    def graded(self, **kwargs):
        return self.verify(allowlist=allowlist(), fetch=lambda url: YAML.encode(), **kwargs)

    def test_unchanged_without_allowlist(self):
        result, out = self.verify()
        self.assertEqual(result, [])
        self.assertNotIn("Allowlist", out)

    def test_with_allowlist(self):
        result, out = self.graded()
        self.assertEqual(result, [])
        self.assertIn("Allowlist: images", out)
        self.assertIn("Allowlist: deployed compose files", out)
        result, _ = self.verify(allowlist=allowlist(), fetch=lambda url: b"other")
        self.assertEqual(len(result), 1)

    @staticmethod
    def section(out, title):
        return out.split(title, 1)[1].split("🔐", 1)[0]

    def test_tdx_compose_not_bound_to_quote(self):
        result, out = self.graded(intel_result=quote_for("other text"))
        self.assertTrue(any("app_compose is not bound to the verified quote" in r for r in result))
        self.assertNotIn("accepted", self.section(out, "Allowlist: images in the attested app_compose"))

    def test_tdx_missing_or_unverified_mrconfig(self):
        for quote in (quote_for(mrconfig=""), quote_for(verified=False)):
            result, out = self.graded(intel_result=quote)
            self.assertTrue(any("not bound to the verified quote" in r for r in result))
            self.assertNotIn("accepted", self.section(out, "Allowlist: images in the attested app_compose"))

    def test_actions_not_graded_when_hash_check_fails(self):
        bad_hash = {**tcb(YAML), "compose_manager_attestation": bound_cm(actions_hash="00" * 32)}
        bad_hash["info"]["tcb_info"]["app_compose"] = app_compose_text()
        no_report_data = {**tcb(YAML), "compose_manager_attestation": bound_cm(report_data=None)}
        no_report_data["info"]["tcb_info"]["app_compose"] = app_compose_text()
        for att in (bad_hash, no_report_data):
            result, out = self.graded(attestation=att)
            self.assertTrue(any("not bound to the report data" in r for r in result))
            self.assertNotIn("Allowlist: deployed compose files", out)
            self.assertIn("✓ image example/app", out)  # the images were still graded: the compose is bound

    def test_actions_missing_fails_when_required(self):
        att = tcb(YAML)
        att["info"]["tcb_info"]["app_compose"] = app_compose_text()
        result, _ = self.graded(attestation=att)
        self.assertTrue(any("not bound to the report data" in r for r in result))

    def test_snp_compose_bound(self):
        snp = mock.Mock(key_provider="k", compose_hash=sha256(app_compose_text().encode()).hexdigest())
        result, out = self.graded(tee="sev-snp", snp_result=snp)
        self.assertEqual(result, [])
        self.assertIn("✓ image example/app", out)

    def test_snp_without_app_compose_is_not_graded(self):
        snp = mock.Mock(key_provider="k", compose_hash="00" * 32)
        att = {"info": {"tcb_info": {}}, "compose_manager_attestation": bound_cm()}
        result, out = self.graded(tee="sev-snp", snp_result=snp, attestation=att)
        self.assertTrue(any("app_compose is not bound to the verified quote" in r for r in result))
        self.assertNotIn("✓ image", out.split("Allowlist: deployed")[0])

    def test_snp_mismatch_still_raises(self):
        snp = mock.Mock(key_provider="k", compose_hash="00" * 32)
        with self.assertRaises(mv.SnpVerificationError):
            self.graded(tee="sev-snp", snp_result=snp)

    def test_run_exits_nonzero_on_failure(self):
        args = mock.Mock(model="m", verify_tls=False, snp_min_tcb=None, snp_allowed_measurement=None, allowlist="x.json")
        report = {"gateway_attestation": tcb(YAML), "model_attestations": []}
        d = data()
        d["images"] = {}
        async def fake_verify(*a, **k):
            return mv.check_allowlist_images(k["allowlist"], a[0])
        with (
            mock.patch.object(mv.golden, "load", return_value=allowlist(d)),
            mock.patch.object(mv, "fetch_report", return_value=report),
            mock.patch.object(mv, "verify_attestation", side_effect=fake_verify),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(golden.AllowlistError):
                asyncio.run(mv.run(args))

    def test_run_without_flag_does_not_load(self):
        args = mock.Mock(model="m", verify_tls=False, snp_min_tcb=None, snp_allowed_measurement=None, allowlist=None)
        async def fake_verify(*a, **k):
            return []
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(mv.golden, "load") as load,
            mock.patch.object(mv, "fetch_report", return_value={"gateway_attestation": {}, "model_attestations": []}),
            mock.patch.object(mv, "verify_attestation", side_effect=fake_verify),
            redirect_stdout(io.StringIO()),
        ):
            asyncio.run(mv.run(args))
        load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
