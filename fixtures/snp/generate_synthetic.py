#!/usr/bin/env python3
"""Generate fixtures/snp/synthetic.json: SYNTHETIC SEV-SNP evidence for the verifier tests.

Nothing here comes from AMD hardware. The certificates are signed by throwaway test keys
(the "ARK" and "ASK" below are not AMD's), the reports are built and signed by this script, and
the quote bytes of the TDX entries are filler. The tests inject these roots; the pinned AMD
roots never accept them. Real AMD evidence lives in the other files of this directory.

Run from the repository root with the dependencies of requirements.txt:

    python3 fixtures/snp/generate_synthetic.py
"""

import datetime
import hashlib
import json
import os
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

OUT = os.path.join(os.path.dirname(__file__), "synthetic.json")
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2046, 1, 1, tzinfo=datetime.timezone.utc)

SIGNING_ADDRESS = "0x" + "ab" * 20
NONCE = "11" * 32
TLS_FINGERPRINT = "ee" * 32
APP_COMPOSE = json.dumps({"docker_compose_file": "services: {}  # synthetic"})
COMPOSE_HASH = hashlib.sha256(APP_COMPOSE.encode()).hexdigest()
CHIP_ID = bytes(range(1, 65))
MEASUREMENT = bytes([0x5A]) * 48

OID = x509.ObjectIdentifier
EXT_OIDS = {
    "bootloader": "1.3.6.1.4.1.3704.1.3.1",
    "tee": "1.3.6.1.4.1.3704.1.3.2",
    "snp": "1.3.6.1.4.1.3704.1.3.3",
    "microcode": "1.3.6.1.4.1.3704.1.3.8",
    "fmc": "1.3.6.1.4.1.3704.1.3.9",
    "hwid": "1.3.6.1.4.1.3704.1.4",
}


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def der_int(value):
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return b"\x02" + bytes([len(body)]) + body


def make_ca(subject, issuer_name, key, signer, serial, is_ca=True):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    return builder.sign(signer, hashes.SHA384())


def make_vcek(vcek_key, ask_cert, ask_key, tcb, hwid, turin=False):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name("SYNTHETIC-VCEK"))
        .issuer_name(ask_cert.subject)
        .public_key(vcek_key.public_key())
        .serial_number(7)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )
    for key in ("bootloader", "tee", "snp", "microcode") + (("fmc",) if turin else ()):
        builder = builder.add_extension(
            x509.UnrecognizedExtension(OID(EXT_OIDS[key]), der_int(tcb[key])), critical=False
        )
    encoded = (b"\x04\x08" + hwid[:8]) if turin else hwid
    builder = builder.add_extension(
        x509.UnrecognizedExtension(OID(EXT_OIDS["hwid"]), encoded), critical=False
    )
    return builder.sign(ask_key, hashes.SHA384())


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def tcb_bytes(tcb, turin):
    if turin:
        return bytes([tcb["fmc"], tcb["bootloader"], tcb["tee"], tcb["snp"], 0, 0, 0, tcb["microcode"]])
    return bytes([tcb["bootloader"], tcb["tee"], 0, 0, 0, 0, tcb["snp"], tcb["microcode"]])


def mr_config_document(compose_hash=COMPOSE_HASH):
    return json.dumps(
        {
            "app_id": compose_hash[:40],
            "compose_hash": compose_hash,
            "instance_id": "cd" * 20,
            "key_provider": "kms",
            "key_provider_id": "ef" * 32,
            "version": 3,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def host_data(document):
    return hashlib.sha256(b"dstack-mr-config-v3:\x00" + document.encode()).digest()


def report_data(signing_address=SIGNING_ADDRESS, nonce=NONCE):
    return bytes.fromhex(signing_address[2:]).ljust(32, b"\0") + bytes.fromhex(nonce)


def build_report(vcek_key, *, tcb, turin=False, version=3, policy=0x30000, vmpl=0,
                 key_info=0, plat_info=0x25, rdata=None, hdata=None, cpuid=None,
                 chip_id=CHIP_ID, committed=None, sign=True, tamper=False):
    r = bytearray(0x4A0)
    struct.pack_into("<I", r, 0, version)
    struct.pack_into("<Q", r, 0x08, policy)
    struct.pack_into("<II", r, 0x30, vmpl, 1)
    struct.pack_into("<Q", r, 0x40, plat_info)
    struct.pack_into("<I", r, 0x48, key_info)
    r[0x50:0x90] = rdata if rdata is not None else report_data()
    r[0x90:0xC0] = MEASUREMENT
    r[0xC0:0xE0] = hdata if hdata is not None else host_data(mr_config_document())
    raw = tcb_bytes(tcb, turin)
    r[0x38:0x40] = raw
    r[0x180:0x188] = raw
    r[0x188:0x18B] = bytes(cpuid or ((0x1A, 2, 1) if turin else (0x19, 1, 1)))
    r[0x1A0:0x1E0] = chip_id
    r[0x1E0:0x1E8] = tcb_bytes(committed or tcb, turin)
    r[0x1F0:0x1F8] = raw
    signature = vcek_key.sign(bytes(r[:0x2A0]), ec.ECDSA(hashes.SHA384()))
    s_r, s_s = utils.decode_dss_signature(signature)
    r[0x2A0:0x2A0 + 48] = s_r.to_bytes(48, "little")
    r[0x2A0 + 72:0x2A0 + 72 + 48] = s_s.to_bytes(48, "little")
    if tamper:
        r[0x90] ^= 1  # changed after signing
    return bytes(r)


# --------------------------------------------------------------- dstack encodings


def compact(n):
    if n < 1 << 6:
        return bytes([n << 2])
    if n < 1 << 14:
        return ((n << 2) | 1).to_bytes(2, "little")
    if n < 1 << 30:
        return ((n << 2) | 2).to_bytes(4, "little")
    raise ValueError(n)


def scale_vec(b):
    return compact(len(b)) + b


def scale_snp(report, certs, mr_config, rdata):
    out = b"\x00\x03" + scale_vec(report) + compact(len(certs))
    for cert in certs:
        out += scale_vec(cert)
    out += scale_vec(mr_config.encode())
    out += compact(1) + scale_vec(b"system-ready") + scale_vec(b"")  # one runtime event
    return out + rdata + scale_vec(b"")


def msgpack(value):
    if value is None:
        return b"\xc0"
    if isinstance(value, bool):
        return b"\xc3" if value else b"\xc2"
    if isinstance(value, int):
        assert 0 <= value < 1 << 16
        return bytes([value]) if value < 128 else (b"\xcd" + value.to_bytes(2, "big"))
    if isinstance(value, str):
        data = value.encode()
        return (bytes([0xA0 | len(data)]) if len(data) < 32 else b"\xda" + len(data).to_bytes(2, "big")) + data
    if isinstance(value, bytes):
        return b"\xc5" + len(value).to_bytes(2, "big") + value
    if isinstance(value, list):
        return b"\xdc" + len(value).to_bytes(2, "big") + b"".join(msgpack(v) for v in value)
    if isinstance(value, dict):
        return b"\xde" + len(value).to_bytes(2, "big") + b"".join(
            msgpack(k) + msgpack(v) for k, v in value.items()
        )
    raise TypeError(value)


def msgpack_snp(report, certs, mr_config, rdata, as_arrays=False):
    def blob(b):
        return list(b) if as_arrays else b

    return msgpack(
        {
            "version": 1,
            "platform": {
                "kind": "sev-snp",
                "data": {
                    "report": blob(report),
                    "cert_chain": [blob(c) for c in certs],
                    "mr_config": mr_config,
                },
            },
            "stack": {
                "kind": "dstack",
                "data": {"report_data": blob(rdata), "runtime_events": [], "config": ""},
            },
        }
    )


def cert_table(ask, vcek):
    import uuid

    ask_guid = uuid.UUID("4ab7b379-bbac-4fe4-a02f-05aef327c782").bytes
    vcek_guid = uuid.UUID("63da758d-e664-4564-adc5-f4b93be8accd").bytes
    header = 24 * 3
    entries = ask_guid + struct.pack("<II", header, len(ask))
    entries += vcek_guid + struct.pack("<II", header + len(ask), len(vcek))
    return entries + bytes(24) + ask + vcek


# ----------------------------------------------------------------------- build


def crl(ark_cert, ark_key, revoked_serials, this_update, next_update):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ark_cert.subject)
        .last_update(this_update)
        .next_update(next_update)
    )
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(this_update)
            .build()
        )
    return builder.sign(ark_key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)


def main():
    out = {
        "_comment": (
            "SYNTHETIC test data generated by generate_synthetic.py. Not AMD hardware output; "
            "the roots below are throwaway test keys and are never trusted by the pinned AMD roots."
        ),
        "context": {
            "signing_address": SIGNING_ADDRESS,
            "signing_algo": "ecdsa",
            "nonce": NONCE,
            "tls_cert_fingerprint": TLS_FINGERPRINT,
            "app_compose": APP_COMPOSE,
            "compose_hash": COMPOSE_HASH,
            "measurement": MEASUREMENT.hex(),
            "now": int(NOW.timestamp()),
        },
        "products": {},
        "variants": {},
    }

    tcbs = {
        "milan": {"bootloader": 4, "tee": 0, "snp": 22, "microcode": 209},
        "turin": {"fmc": 6, "bootloader": 3, "tee": 0, "snp": 5, "microcode": 90},
    }
    keys = {}
    for product in ("milan", "turin"):
        ark_key = ec.generate_private_key(ec.SECP384R1())
        ask_key = ec.generate_private_key(ec.SECP384R1())
        vcek_key = ec.generate_private_key(ec.SECP384R1())
        ark = make_ca(f"SYNTHETIC-ARK-{product}", name(f"SYNTHETIC-ARK-{product}"), ark_key, ark_key, 1)
        ask = make_ca(f"SYNTHETIC-ASK-{product}", ark.subject, ask_key, ark_key, 2)
        keys[product] = (ark, ark_key, ask, ask_key, vcek_key)
        out["products"][product] = {
            "ark_pem": pem(ark),
            "ask_pem": pem(ask),
            "ask_serial": 2,
            "crl_der": crl(ark, ark_key, [], NOW - datetime.timedelta(days=5), NOW + datetime.timedelta(days=20)).hex(),
            "crl_revoked_der": crl(ark, ark_key, [2], NOW - datetime.timedelta(days=5), NOW + datetime.timedelta(days=20)).hex(),
            "crl_stale_der": crl(ark, ark_key, [], NOW - datetime.timedelta(days=60), NOW - datetime.timedelta(days=30)).hex(),
            "reported_tcb": tcbs[product],
        }

    def variant(name_, product="milan", certs="pair", mr_config=None, stack_report_data=None,
                vcek_tcb=None, vcek_hwid=None, other_ark=False, **report_kwargs):
        turin = product == "turin"
        ark, ark_key, ask, ask_key, vcek_key = keys[product]
        tcb = tcbs[product]
        vcek = make_vcek(vcek_key, ask, ask_key, vcek_tcb or tcb, vcek_hwid or CHIP_ID, turin)
        report = build_report(vcek_key, tcb=tcb, turin=turin, **report_kwargs)
        document = mr_config or mr_config_document()
        rdata = stack_report_data or report[0x50:0x90]
        if certs == "pair":
            chain = [pem(ask).encode(), der(vcek)]
        elif certs == "table":
            chain = [cert_table(der(ask), der(vcek))]
        else:
            chain = []
        # SCALE for every variant; MessagePack (bytes and integer-array forms) for a few.
        entry = {"product": product, "scale": scale_snp(report, chain, document, rdata).hex()}
        if name_ in ("valid", "valid_turin", "stack_report_data_mismatch"):
            entry["msgpack"] = msgpack_snp(report, chain, document, rdata).hex()
        if name_ == "valid":
            entry["msgpack_arrays"] = msgpack_snp(report, chain, document, rdata, as_arrays=True).hex()
        if certs == "none":
            entry["vcek_der"] = der(vcek).hex()
        out["variants"][name_] = entry

    variant("valid")
    variant("valid_certificate_table", certs="table")
    variant("valid_no_certificates", certs="none")
    variant("valid_turin", product="turin")
    variant("debug_enabled", policy=0x30000 | 1 << 19)
    variant("migration_agent", policy=0x30000 | 1 << 18)
    variant("vmpl1", vmpl=1)
    variant("masked_chip_key", key_info=2)
    variant("vlek_signing_key", key_info=1 << 2)
    variant("smt_enabled_but_not_allowed", policy=1 << 17, plat_info=0x25)
    variant("bad_host_data", hdata=bytes(32))
    variant("compose_hash_mismatch", mr_config=mr_config_document("77" * 32),
            hdata=host_data(mr_config_document("77" * 32)))
    variant("stack_report_data_mismatch", stack_report_data=bytes(64))
    variant("report_version_2", version=2)
    variant("unknown_cpu", cpuid=(0x17, 1, 1))
    variant("other_chip_vcek", vcek_hwid=bytes([9]) * 64)
    variant("other_tcb_vcek", vcek_tcb={**tcbs["milan"], "snp": 21})
    variant("tampered_report", tamper=True)
    variant("low_committed_tcb", committed={**tcbs["milan"], "snp": 10})
    tls_first = hashlib.sha256(bytes.fromhex(SIGNING_ADDRESS[2:]) + bytes.fromhex(TLS_FINGERPRINT)).digest()
    variant("tls_binding", rdata=tls_first + bytes.fromhex(NONCE))
    variant("wrong_nonce", rdata=report_data(nonce="22" * 32))
    variant("wrong_signing_address", rdata=report_data(signing_address="0x" + "cd" * 20))

    # TDX evidence inside dstack_attestation. The quote is filler: only the framing is tested.
    quote = b"SYNTHETIC-TDX-QUOTE"
    out["tdx_in_dstack"] = {
        "quote_hex": quote.hex(),
        "scale": (b"\x00\x00" + scale_vec(quote) + compact(0)).hex(),
        "msgpack": msgpack(
            {
                "version": 1,
                "platform": {"kind": "tdx", "data": {"quote": quote, "event_log": []}},
                "stack": {"kind": "dstack", "data": {"report_data": bytes(64), "runtime_events": [], "config": ""}},
            }
        ).hex(),
    }
    with open(OUT, "w", encoding="utf-8") as handle:
        json.dump(out, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print("wrote", OUT, os.path.getsize(OUT), "bytes")


if __name__ == "__main__":
    main()
