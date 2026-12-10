"""AMD SEV-SNP evidence verification for dstack attestations.

Verifies, offline except for AMD KDS collateral:

* the VCEK -> ASK -> ARK certificate chain (the ARK is pinned in ``snp_roots``),
* the report signature,
* the binding between the report and the VCEK (chip id, TCB),
* the guest policy (no debug, no migration agent), VMPL 0 and the signing key,
* a minimum TCB per product (optional input),
* that HOST_DATA binds the ``mr_config`` document that names the compose hash,
* optionally, that the launch measurement is one of the caller's approved values.

The caller checks ``report_data`` against the request nonce and signing key with the same
function the Intel TDX path uses.

Collateral comes from AMD KDS. Pass ``fetch`` to supply it yourself (tests do).
"""

from __future__ import annotations

import base64
import calendar
import functools
import hashlib
import json
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from snp_roots import AMD_CHAINS

KDS_BASE = "https://kdsintf.amd.com/vcek/v1"
MAX_ATTESTATION_HEX = 20 * 1024 * 1024
MAX_COLLATERAL_BYTES = 1024 * 1024

REPORT_LEN = 0x4A0
SIGNED_LEN = 0x2A0
MR_CONFIG_V3_HOST_DATA_DOMAIN = b"dstack-mr-config-v3:\x00"

PRODUCTS = ("milan", "genoa", "turin")
KDS_NAMES = {"milan": "Milan", "genoa": "Genoa", "turin": "Turin"}

OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_MGF1 = "1.2.840.113549.1.1.8"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
# VCEK extensions (AMD KDS interface specification).
OID_BOOTLOADER = "1.3.6.1.4.1.3704.1.3.1"
OID_TEE = "1.3.6.1.4.1.3704.1.3.2"
OID_SNP = "1.3.6.1.4.1.3704.1.3.3"
OID_UCODE = "1.3.6.1.4.1.3704.1.3.8"
OID_FMC = "1.3.6.1.4.1.3704.1.3.9"
OID_HWID = "1.3.6.1.4.1.3704.1.4"

# Certificate table GUIDs (Linux SNP guest driver / hypervisor extended report).
GUID_ASK = uuid.UUID("4ab7b379-bbac-4fe4-a02f-05aef327c782")
GUID_VCEK = uuid.UUID("63da758d-e664-4564-adc5-f4b93be8accd")
GUID_VLEK = uuid.UUID("a8074bc2-a25a-483e-aae6-39c045a0b8a1")

TCB_COMPONENTS = ("bootloader", "tee", "snp", "microcode")


class SnpVerificationError(Exception):
    """The SEV-SNP evidence failed verification."""


class UnsupportedTeeError(Exception):
    """The report names a TEE this verifier does not implement."""


def _fail(message: str):
    raise SnpVerificationError(message)


# --------------------------------------------------------------------------- DER


@dataclass
class _Tlv:
    tag: int
    value: bytes
    raw: bytes


def _read_tlv(data: bytes, offset: int = 0) -> tuple[_Tlv, int]:
    if offset + 2 > len(data):
        _fail("truncated DER")
    tag = data[offset]
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            _fail("unsupported DER length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + length > len(data):
        _fail("truncated DER")
    end = pos + length
    return _Tlv(tag, data[pos:end], data[offset:end]), end


def _children(value: bytes) -> list[_Tlv]:
    items = []
    offset = 0
    while offset < len(value):
        item, offset = _read_tlv(value, offset)
        items.append(item)
    return items


def _parse_exact(data: bytes) -> _Tlv:
    item, end = _read_tlv(data)
    if end != len(data):
        _fail("trailing bytes after DER structure")
    return item


def _oid(value: bytes) -> str:
    if not value:
        _fail("empty OID")
    arcs = []
    number = 0
    for byte in value:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(number)
            number = 0
    if value[-1] & 0x80:
        _fail("truncated OID")
    first = arcs[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def _der_int(item: _Tlv) -> int:
    if item.tag != 0x02 or not item.value:
        _fail("expected DER INTEGER")
    return int.from_bytes(item.value, "big", signed=True)


def _der_u8(value: bytes) -> int:
    number = _der_int(_parse_exact(value))
    if not 0 <= number <= 255:
        _fail("TCB component out of range")
    return number


def _der_time(item: _Tlv) -> int:
    text = item.value.decode("ascii", "replace")
    if item.tag == 0x17 and re.fullmatch(r"\d{12}Z", text):
        year = int(text[:2])
        year += 1900 if year >= 50 else 2000
        text = f"{year}{text[2:]}"
    elif not (item.tag == 0x18 and re.fullmatch(r"\d{14}Z", text)):
        _fail("unsupported DER time")
    parts = [int(text[i : i + n]) for i, n in ((0, 4), (4, 2), (6, 2), (8, 2), (10, 2), (12, 2))]
    return calendar.timegm((*parts, 0, 0, 0))


def _check_signature_algorithm(alg: _Tlv) -> str:
    """Accept only ECDSA/SHA-384 or RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt."""
    try:
        return _signature_algorithm(alg)
    except (IndexError, KeyError):
        _fail("malformed signature algorithm")


def _signature_algorithm(alg: _Tlv) -> str:
    parts = _children(alg.value)
    if alg.tag != 0x30 or not parts or parts[0].tag != 0x06:
        _fail("malformed signature algorithm")
    oid = _oid(parts[0].value)
    if oid == OID_ECDSA_SHA384 and len(parts) == 1:
        return "ecdsa"
    if oid == OID_RSA_PSS and len(parts) == 2 and parts[1].tag == 0x30:
        fields = {item.tag: item for item in _children(parts[1].value)}

        def hash_is_sha384(item: _Tlv) -> bool:
            inner = _children(item.value)
            return (
                len(inner) >= 1
                and inner[0].tag == 0x30
                and _oid(_children(inner[0].value)[0].value) == OID_SHA384
            )

        mgf = _children(fields[0xA1].value)[0] if 0xA1 in fields else None
        mgf_parts = _children(mgf.value) if mgf is not None else []
        ok = (
            0xA0 in fields
            and hash_is_sha384(fields[0xA0])
            and len(mgf_parts) == 2
            and _oid(mgf_parts[0].value) == OID_MGF1
            and _oid(_children(mgf_parts[1].value)[0].value) == OID_SHA384
            and 0xA2 in fields
            and _der_int(_children(fields[0xA2].value)[0]) == 48
            and (0xA3 not in fields or _der_int(_children(fields[0xA3].value)[0]) == 1)
        )
        if ok:
            return "rsa-pss"
    _fail("unsupported signature algorithm")


def _verify_signed(spki: bytes, alg: _Tlv, tbs: bytes, signature: bytes) -> None:
    kind = _check_signature_algorithm(alg)
    try:
        key = serialization.load_der_public_key(spki)
        if kind == "ecdsa":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                _fail("signature algorithm does not match the issuer key")
            key.verify(signature, tbs, ec.ECDSA(hashes.SHA384()))
        else:
            if not isinstance(key, rsa.RSAPublicKey):
                _fail("signature algorithm does not match the issuer key")
            key.verify(
                signature,
                tbs,
                padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48),
                hashes.SHA384(),
            )
    except InvalidSignature:
        _fail("certificate or CRL signature is invalid")
    except ValueError:
        _fail("unusable issuer public key")


# ------------------------------------------------------------------------- X.509


@dataclass
class _Cert:
    der: bytes
    tbs: bytes
    outer_alg: _Tlv
    signature: bytes
    serial: int
    issuer: bytes
    subject: bytes
    not_before: int
    not_after: int
    spki: bytes
    extensions: dict = field(default_factory=dict)  # oid -> (critical, value)

    def extension(self, oid: str) -> bytes:
        if oid not in self.extensions:
            _fail(f"certificate lacks extension {oid}")
        return self.extensions[oid][1]

    @property
    def is_ca(self) -> bool:
        ext = self.extensions.get(OID_BASIC_CONSTRAINTS)
        if ext is None:
            return False
        parts = _children(_parse_exact(ext[1]).value)
        return bool(parts) and parts[0].tag == 0x01 and parts[0].value != b"\x00"


def _bit_string(item: _Tlv) -> bytes:
    if item.tag != 0x03 or not item.value or item.value[0] != 0:
        _fail("malformed BIT STRING")
    return item.value[1:]


def _extensions(items: list[_Tlv]) -> dict:
    result: dict = {}
    for ext in items:
        parts = _children(ext.value)
        if ext.tag != 0x30 or len(parts) not in (2, 3) or parts[0].tag != 0x06:
            _fail("malformed extension")
        critical = len(parts) == 3 and parts[1].value != b"\x00"
        octets = parts[-1]
        if octets.tag != 0x04:
            _fail("malformed extension")
        oid = _oid(parts[0].value)
        if oid in result:
            _fail("duplicate certificate extension")
        result[oid] = (critical, octets.value)
    return result


def _parse_cert(der: bytes) -> _Cert:
    cert = _parse_exact(der)
    top = _children(cert.value)
    if cert.tag != 0x30 or len(top) != 3:
        _fail("malformed certificate")
    tbs = top[0]
    fields = _children(tbs.value)
    index = 1 if fields and fields[0].tag == 0xA0 else 0
    try:
        serial, inner_alg, issuer, validity, subject, spki = fields[index : index + 6]
    except ValueError:
        _fail("malformed certificate")
    if inner_alg.raw != top[1].raw:
        _fail("certificate signature algorithm mismatch")
    times = _children(validity.value)
    if len(times) != 2:
        _fail("malformed validity")
    exts = {}
    for extra in fields[index + 6 :]:
        if extra.tag == 0xA3:
            exts = _extensions(_children(_parse_exact(extra.value).value))
    return _Cert(
        der=der,
        tbs=tbs.raw,
        outer_alg=top[1],
        signature=_bit_string(top[2]),
        serial=_der_int(serial),
        issuer=issuer.raw,
        subject=subject.raw,
        not_before=_der_time(times[0]),
        not_after=_der_time(times[1]),
        spki=spki.raw,
        extensions=exts,
    )


def _verify_cert(cert: _Cert, issuer: _Cert) -> None:
    _verify_signed(issuer.spki, cert.outer_alg, cert.tbs, cert.signature)


def _pem_to_der(pem: bytes) -> list[bytes]:
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.DOTALL
    )
    return [base64.b64decode(b"".join(block.split())) for block in blocks]


def _certificate_der(data: bytes) -> bytes:
    if data.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
        blocks = _pem_to_der(data)
        if len(blocks) != 1:
            _fail("expected one PEM certificate")
        return blocks[0]
    return data


# ---------------------------------------------------------------------- anchors


@dataclass
class Anchor:
    product: str
    ark: _Cert
    ask: _Cert


def _anchor(product: str, ask_der: bytes, ark_der: bytes) -> Anchor:
    ark = _parse_cert(ark_der)
    ask = _parse_cert(ask_der)
    if not (ark.is_ca and ask.is_ca) or ark.subject != ark.issuer or ask.issuer != ark.subject:
        _fail("invalid AMD ASK/ARK pair")
    _verify_cert(ark, ark)
    _verify_cert(ask, ark)
    return Anchor(product, ark, ask)


def anchor_from_pem(product: str, ask_pem: str, ark_pem: str) -> Anchor:
    """Build a trust anchor from PEM certificates (tests inject their own roots this way)."""
    return _anchor(product, _certificate_der(ask_pem.encode()), _certificate_der(ark_pem.encode()))


@functools.lru_cache(maxsize=1)
def pinned_anchors() -> dict[str, Anchor]:
    """The AMD ASK/ARK pairs pinned in ``snp_roots``, validated on first use."""
    anchors = {}
    for product, pem in AMD_CHAINS.items():
        ask_der, ark_der = _pem_to_der(pem.encode())
        anchors[product] = _anchor(product, ask_der, ark_der)
    return anchors


# ------------------------------------------------------------------------ report


@dataclass
class SnpReport:
    raw: bytes
    version: int
    policy: int
    vmpl: int
    plat_info: int
    key_info: int
    report_data: bytes
    measurement: bytes
    host_data: bytes
    reported_tcb_raw: bytes
    committed_tcb_raw: bytes
    launch_tcb_raw: bytes
    cpuid: tuple[int, int, int]
    chip_id: bytes
    sig_algo: int

    @property
    def debug_allowed(self) -> bool:
        return bool(self.policy >> 19 & 1)

    @property
    def migration_agent_allowed(self) -> bool:
        return bool(self.policy >> 18 & 1)

    @property
    def signing_key(self) -> int:
        return self.key_info >> 2 & 7

    @property
    def chip_key_masked(self) -> bool:
        return bool(self.key_info >> 1 & 1)


def parse_report(report: bytes) -> SnpReport:
    if len(report) != REPORT_LEN:
        _fail("invalid SNP report length")
    version, = struct.unpack_from("<I", report, 0)
    # The signed CPUID (family, model, stepping) first appears in version 3. It selects the
    # product and therefore the AMD roots, so older reports are refused.
    if not 3 <= version <= 5:
        _fail(f"unsupported SNP report version {version}; version 3 or later is required")
    policy, = struct.unpack_from("<Q", report, 0x08)
    vmpl, sig_algo = struct.unpack_from("<II", report, 0x30)
    plat_info, = struct.unpack_from("<Q", report, 0x40)
    key_info, = struct.unpack_from("<I", report, 0x48)
    return SnpReport(
        raw=report,
        version=version,
        policy=policy,
        vmpl=vmpl,
        plat_info=plat_info,
        key_info=key_info,
        report_data=report[0x50:0x90],
        measurement=report[0x90:0xC0],
        host_data=report[0xC0:0xE0],
        reported_tcb_raw=report[0x180:0x188],
        committed_tcb_raw=report[0x1E0:0x1E8],
        launch_tcb_raw=report[0x1F0:0x1F8],
        cpuid=(report[0x188], report[0x189], report[0x18A]),
        chip_id=report[0x1A0:0x1E0],
        sig_algo=sig_algo,
    )


def product_from_cpuid(cpuid: tuple[int, int, int]) -> str:
    family, model, _ = cpuid
    if family == 0x19 and model <= 0x0F:
        return "milan"
    if family == 0x19 and (0x10 <= model <= 0x1F or 0xA0 <= model <= 0xAF):
        return "genoa"
    if family == 0x1A and model <= 0x11:
        return "turin"
    _fail(f"unsupported AMD CPU (family 0x{family:x}, model 0x{model:x})")


def parse_tcb(raw: bytes, product: str) -> dict:
    """Decode an 8-byte TCB_VERSION. Turin carries an FMC component and a different layout."""
    if product == "turin":
        return {
            "fmc": raw[0],
            "bootloader": raw[1],
            "tee": raw[2],
            "snp": raw[3],
            "microcode": raw[7],
        }
    return {"bootloader": raw[0], "tee": raw[1], "snp": raw[6], "microcode": raw[7]}


# --------------------------------------------------------------------- collateral


def default_fetch(url: str) -> bytes:
    """Fetch public AMD KDS collateral over HTTPS."""
    import requests

    if not url.startswith(KDS_BASE + "/"):
        _fail("refusing to fetch collateral outside AMD KDS")
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    if len(response.content) > MAX_COLLATERAL_BYTES:
        _fail("collateral exceeds size limit")
    return response.content


def vcek_url(product: str, report: SnpReport) -> str:
    tcb = parse_tcb(report.reported_tcb_raw, product)
    chip = report.chip_id[:8] if product == "turin" else report.chip_id
    url = (
        f"{KDS_BASE}/{KDS_NAMES[product]}/{chip.hex()}?blSPL={tcb['bootloader']}"
        f"&teeSPL={tcb['tee']}&snpSPL={tcb['snp']}&ucodeSPL={tcb['microcode']}"
    )
    if "fmc" in tcb:
        url += f"&fmcSPL={tcb['fmc']}"
    return url


def _certificate_table(table: bytes) -> tuple[bytes, bytes]:
    ask = vcek = None
    for offset in range(0, len(table) - len(table) % 24, 24):
        entry = table[offset : offset + 24]
        if entry == bytes(24):
            if ask is None or vcek is None:
                _fail("SNP certificate table lacks the ASK or VCEK")
            return ask, vcek
        guid = uuid.UUID(bytes=entry[:16])
        start, size = struct.unpack("<II", entry[16:24])
        if start < 24 or size == 0 or start + size > len(table):
            _fail("invalid SNP certificate range")
        data = table[start : start + size]
        if guid == GUID_ASK:
            if ask is not None:
                _fail("duplicate SNP ASK")
            ask = data
        elif guid == GUID_VCEK:
            if vcek is not None:
                _fail("duplicate SNP VCEK")
            vcek = data
        elif guid == GUID_VLEK:
            _fail("VLEK-signed reports are not supported")
    _fail("unterminated SNP certificate table")


# --------------------------------------------------------------------------- CRL


def check_crl(anchor: Anchor, der: bytes, now: int) -> None:
    """The ASK must not be on the current ARK-signed revocation list."""
    crl = _parse_exact(der)
    top = _children(crl.value)
    if crl.tag != 0x30 or len(top) != 3:
        _fail("malformed AMD CRL")
    tbs = _children(top[0].value)
    index = 1 if tbs and tbs[0].tag == 0x02 else 0
    try:
        inner_alg, issuer, this_update = tbs[index : index + 3]
    except ValueError:
        _fail("malformed AMD CRL")
    index += 3
    next_update = None
    if index < len(tbs) and tbs[index].tag in (0x17, 0x18):
        next_update = tbs[index]
        index += 1
    revoked = []
    critical = False
    for extra in tbs[index:]:
        if extra.tag == 0x30:
            for entry in _children(extra.value):
                parts = _children(entry.value)
                if len(parts) < 2:
                    _fail("malformed AMD CRL entry")
                revoked.append(_der_int(parts[0]))
                if len(parts) == 3:
                    critical |= any(c for c, _ in _extensions(_children(parts[2].value)).values())
        elif extra.tag == 0xA0:
            critical |= any(
                c for c, _ in _extensions(_children(_parse_exact(extra.value).value)).values()
            )
        else:
            _fail("malformed AMD CRL")
    if inner_alg.raw != top[1].raw or issuer.raw != anchor.ark.subject:
        _fail("invalid AMD CRL issuer or encoding")
    _verify_signed(anchor.ark.spki, top[1], top[0].raw, _bit_string(top[2]))
    if next_update is None or not _der_time(this_update) <= now < _der_time(next_update):
        _fail("AMD CRL is not current")
    if critical:
        _fail("unsupported critical AMD CRL extension")
    if anchor.ask.serial in revoked:
        _fail("AMD ASK is revoked")


# --------------------------------------------------------------------- the check


@dataclass
class SnpOptions:
    """Inputs of the SNP verification.

    ``min_tcb`` maps a product to its minimum security versions, for example
    ``{"milan": {"bootloader": 4, "tee": 0, "snp": 22, "microcode": 209}}``. Turin also needs
    ``fmc``. When given, the reported, committed and launch TCBs must all meet the minimum of
    the report's product, and a product without an entry fails. When omitted, no minimum is
    enforced and ``SnpResult.tcb_floor_enforced`` is False.

    ``allowed_measurements`` lists approved launch measurements (48-byte hex). When given,
    the report's measurement must be one of them.

    ``fetch(url) -> bytes`` supplies AMD KDS collateral. ``now`` is a unix time.
    ``anchors`` replaces the pinned AMD roots (tests only).
    """

    min_tcb: Optional[dict] = None
    allowed_measurements: Optional[list] = None
    fetch: Callable[[str], bytes] = default_fetch
    now: Optional[int] = None
    anchors: Optional[dict] = None


@dataclass
class SnpResult:
    product: str
    report_data: bytes
    measurement: str
    chip_id: str
    reported_tcb: dict
    tcb_floor_enforced: bool
    measurement_allowed: Optional[bool]
    compose_hash: str
    key_provider: Optional[str]
    mr_config: dict
    host_data: str
    notes: list = field(default_factory=list)

    @property
    def tcb_status(self) -> str:
        return "UpToDate" if self.tcb_floor_enforced else "Unchecked"


def host_data_for_document(document: str) -> bytes:
    return hashlib.sha256(MR_CONFIG_V3_HOST_DATA_DOMAIN + document.encode()).digest()


def _meets(tcb: dict, minimum: dict) -> bool:
    return all(tcb.get(name, 0) >= minimum.get(name, 0) for name in (*TCB_COMPONENTS, "fmc"))


def _normalize_min_tcb(min_tcb: dict) -> dict:
    normalized = {}
    for product, entry in min_tcb.items():
        if product.lower() not in PRODUCTS or not isinstance(entry, dict):
            _fail(f"invalid minimum TCB entry {product!r}")
        allowed = {*TCB_COMPONENTS, "fmc"}
        if set(entry) - allowed:
            _fail(f"unknown minimum TCB component for {product}")
        if product.lower() == "turin" and "fmc" not in entry:
            _fail("Turin requires a minimum FMC version")
        values = {}
        for name, value in entry.items():
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
                _fail(f"invalid minimum TCB value for {product}.{name}")
            values[name] = value
        normalized[product.lower()] = values
    return normalized


def verify_snp_evidence(
    report_bytes: bytes,
    cert_chain: list,
    mr_config: str,
    options: Optional[SnpOptions] = None,
) -> SnpResult:
    """Verify one SNP report. Raises SnpVerificationError on any failure."""
    options = options or SnpOptions()
    now = int(time.time()) if options.now is None else options.now
    min_tcb = _normalize_min_tcb(options.min_tcb) if options.min_tcb is not None else None

    report = parse_report(report_bytes)
    if report.sig_algo != 1:
        _fail("unsupported report signature algorithm")
    product = product_from_cpuid(report.cpuid)
    anchors = options.anchors if options.anchors is not None else pinned_anchors()
    if product not in anchors:
        _fail(f"no trust anchor for {product}")
    pinned = anchors[product]
    base = f"{KDS_BASE}/{KDS_NAMES[product]}"

    # Certificates: fetched from KDS, or supplied by the guest as an ASK/VCEK pair or as the
    # kernel's certificate table.
    if len(cert_chain) == 0:
        chain = _pem_to_der(options.fetch(f"{base}/cert_chain"))
        if not chain:
            _fail("KDS returned no ASK")
        ask_der, vcek_der = chain[0], _certificate_der(options.fetch(vcek_url(product, report)))
    elif len(cert_chain) == 2:
        ask_der, vcek_der = _certificate_der(cert_chain[0]), _certificate_der(cert_chain[1])
    elif len(cert_chain) == 1:
        ask_raw, vcek_raw = _certificate_table(cert_chain[0])
        ask_der, vcek_der = _certificate_der(ask_raw), _certificate_der(vcek_raw)
    else:
        _fail("invalid SNP certificate chain")

    # AMD may rotate the ASK; the ARK that signs it is always the pinned one.
    anchor = pinned if ask_der == pinned.ask.der else _anchor(product, ask_der, pinned.ark.der)
    vcek = _parse_cert(vcek_der)
    if vcek.issuer != anchor.ask.subject:
        _fail("VCEK was not issued by the ASK")
    _verify_cert(vcek, anchor.ask)
    for cert in (vcek, anchor.ask, anchor.ark):
        if not cert.not_before <= now <= cert.not_after:
            _fail("certificate is outside its validity period")
    check_crl(anchor, options.fetch(f"{base}/crl"), now)

    # Report signature: ECDSA P-384 / SHA-384 over [0, 0x2A0), r and s little-endian.
    try:
        key = serialization.load_der_public_key(vcek.spki)
    except ValueError:
        _fail("unusable VCEK public key")
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp384r1":
        _fail("VCEK key is not P-384")
    sig = report.raw[SIGNED_LEN : SIGNED_LEN + 144]
    if any(sig[48:72]) or any(sig[72 + 48 : 144]):
        _fail("malformed report signature")
    r = int.from_bytes(sig[:48], "little")
    s = int.from_bytes(sig[72 : 72 + 48], "little")
    try:
        key.verify(utils.encode_dss_signature(r, s), report.raw[:SIGNED_LEN], ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        _fail("report signature is invalid")

    # The report is authentic. It must belong to this VCEK: one chip at one TCB.
    reported = parse_tcb(report.reported_tcb_raw, product)
    hwid = vcek.extension(OID_HWID)
    valid = lambda n: n == 64 or (product == "turin" and n == 8)  # noqa: E731
    if valid(len(hwid)):
        chip = hwid
    elif len(hwid) >= 2 and hwid[0] == 0x04 and hwid[1] == len(hwid) - 2 and valid(hwid[1]):
        chip = hwid[2:]
    else:
        _fail("unexpected VCEK HWID encoding")
    if report.chip_id == bytes(64) or not report.chip_id.startswith(chip):
        _fail("VCEK was issued for a different chip")
    cert_tcb = {
        "bootloader": _der_u8(vcek.extension(OID_BOOTLOADER)),
        "tee": _der_u8(vcek.extension(OID_TEE)),
        "snp": _der_u8(vcek.extension(OID_SNP)),
        "microcode": _der_u8(vcek.extension(OID_UCODE)),
    }
    if "fmc" in reported:
        cert_tcb["fmc"] = _der_u8(vcek.extension(OID_FMC))
    if cert_tcb != reported:
        _fail("VCEK was issued for a different TCB")

    # Guest policy and signing key.
    if report.debug_allowed:
        _fail("guest policy allows debugging")
    if report.migration_agent_allowed:
        _fail("guest policy allows a migration agent")
    if report.vmpl != 0 or report.signing_key != 0 or report.chip_key_masked:
        _fail("report is not a VMPL0 report signed by an unmasked VCEK")
    smt_allowed = report.policy >> 16 & 1
    rapl_required = report.policy >> 23 & 1
    cth_required = report.policy >> 24 & 1
    smt_enabled = report.plat_info & 1
    rapl_disabled = report.plat_info >> 3 & 1
    cth_enabled = report.plat_info >> 4 & 1
    if (smt_enabled and not smt_allowed) or (rapl_required and not rapl_disabled) or (
        cth_required and not cth_enabled
    ):
        _fail("platform does not satisfy the guest policy")

    # Minimum TCB (reported, committed and launch).
    if min_tcb is not None:
        if product not in min_tcb:
            _fail(f"no minimum TCB configured for {product}")
        for raw in (report.reported_tcb_raw, report.committed_tcb_raw, report.launch_tcb_raw):
            if not _meets(parse_tcb(raw, product), min_tcb[product]):
                _fail("SNP firmware is below the configured minimum")

    # HOST_DATA binds the exact mr_config document, which names the compose hash.
    if host_data_for_document(mr_config) != report.host_data:
        _fail("HOST_DATA does not match mr_config")
    try:
        document = json.loads(mr_config)
        compose_hash = bytes.fromhex(document["compose_hash"])
    except (ValueError, KeyError, TypeError):
        _fail("mr_config is not a valid dstack document")
    if document.get("version") != 3 or len(compose_hash) != 32:
        _fail("unsupported mr_config document")

    measurement = report.measurement.hex()
    allowed = None
    if options.allowed_measurements is not None:
        allowed = measurement in {m.lower().removeprefix("0x") for m in options.allowed_measurements}
        if not allowed:
            _fail("launch measurement is not in the approved list")

    return SnpResult(
        product=product,
        report_data=report.report_data,
        measurement=measurement,
        chip_id=report.chip_id.hex(),
        reported_tcb=reported,
        tcb_floor_enforced=min_tcb is not None,
        measurement_allowed=allowed,
        compose_hash=compose_hash.hex(),
        key_provider=document.get("key_provider"),
        mr_config=document,
        host_data=report.host_data.hex(),
    )


# ------------------------------------------------------------ dstack attestation


@dataclass
class DstackEvidence:
    platform: str  # "sev-snp" or "tdx"
    report_data: Optional[bytes] = None
    # SNP
    report: Optional[bytes] = None
    cert_chain: list = field(default_factory=list)
    mr_config: Optional[str] = None
    # TDX
    quote: Optional[bytes] = None


class _Scale:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            _fail("truncated SCALE attestation")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def compact(self) -> int:
        first = self.take(1)[0]
        mode = first & 3
        if mode == 0:
            return first >> 2
        if mode == 1:
            return (first | self.take(1)[0] << 8) >> 2
        if mode == 2:
            return (first | int.from_bytes(self.take(3), "little") << 8) >> 2
        count = (first >> 2) + 4
        if count > 4:
            _fail("SCALE length too large")
        return int.from_bytes(self.take(count), "little")

    def bytes_vec(self) -> bytes:
        return self.take(self.compact())

    def string(self) -> str:
        try:
            return self.bytes_vec().decode()
        except UnicodeDecodeError:
            _fail("invalid SCALE string")


def _decode_scale(data: bytes) -> DstackEvidence:
    reader = _Scale(data)
    reader.take(1)  # version 0
    kind = reader.take(1)[0]
    if kind == 0:
        # TDX: only the quote is needed. Its report_data and measurements are in the quote.
        return DstackEvidence(platform="tdx", quote=reader.bytes_vec())
    if kind != 3:
        raise UnsupportedTeeError(f"unsupported dstack platform (SCALE kind {kind})")
    report = reader.bytes_vec()
    cert_chain = [reader.bytes_vec() for _ in range(reader.compact())]
    mr_config = reader.string()
    for _ in range(reader.compact()):  # runtime events: not hardware-bound on SNP
        reader.string()
        reader.bytes_vec()
    report_data = reader.take(64)
    reader.string()  # config
    if reader.pos != len(data):
        _fail("trailing SCALE attestation data")
    return DstackEvidence("sev-snp", report_data, report, cert_chain, mr_config)


class _MsgPack:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            _fail("truncated MessagePack attestation")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def value(self, depth: int = 0):
        if depth > 16:
            _fail("MessagePack nesting too deep")
        b = self.take(1)[0]
        if b <= 0x7F:
            return b
        if b >= 0xE0:
            return b - 256
        if 0x80 <= b <= 0x8F:
            return self.map(b & 0x0F, depth)
        if 0x90 <= b <= 0x9F:
            return [self.value(depth + 1) for _ in range(b & 0x0F)]
        if 0xA0 <= b <= 0xBF:
            return self.text(b & 0x1F)
        fixed = {0xC0: None, 0xC2: False, 0xC3: True}
        if b in fixed:
            return fixed[b]
        if b in (0xC4, 0xC5, 0xC6):
            return self.take(self.uint(1 << (b - 0xC4)))
        if b in (0xCC, 0xCD, 0xCE, 0xCF):
            return self.uint(1 << (b - 0xCC))
        if b in (0xD0, 0xD1, 0xD2, 0xD3):
            width = 1 << (b - 0xD0)
            return int.from_bytes(self.take(width), "big", signed=True)
        if b in (0xD9, 0xDA, 0xDB):
            return self.text(self.uint(1 << (b - 0xD9)))
        if b in (0xDC, 0xDD):
            return [self.value(depth + 1) for _ in range(self.uint(2 if b == 0xDC else 4))]
        if b in (0xDE, 0xDF):
            return self.map(self.uint(2 if b == 0xDE else 4), depth)
        _fail("unsupported MessagePack type")

    def text(self, n: int) -> str:
        try:
            return self.take(n).decode()
        except UnicodeDecodeError:
            _fail("invalid MessagePack string")

    def map(self, n: int, depth: int) -> dict:
        out = {}
        for _ in range(n):
            key = self.value(depth + 1)
            if not isinstance(key, str) or key in out:
                _fail("invalid MessagePack map")
            out[key] = self.value(depth + 1)
        return out


def _as_bytes(value, length: Optional[int] = None) -> bytes:
    if isinstance(value, list) and all(isinstance(v, int) and 0 <= v <= 255 for v in value):
        value = bytes(value)
    if not isinstance(value, (bytes, bytearray)) or (length is not None and len(value) != length):
        _fail("malformed MessagePack byte field")
    return bytes(value)


def _decode_msgpack(data: bytes) -> DstackEvidence:
    reader = _MsgPack(data)
    envelope = reader.value()
    if reader.pos != len(data):
        _fail("trailing MessagePack attestation data")
    if not isinstance(envelope, dict) or envelope.get("version") != 1:
        _fail("unsupported dstack attestation version")
    stack, platform = envelope.get("stack"), envelope.get("platform")
    if not isinstance(stack, dict) or stack.get("kind") != "dstack":
        raise UnsupportedTeeError("unsupported dstack stack")
    if not isinstance(platform, dict) or not isinstance(platform.get("data"), dict):
        _fail("malformed dstack platform")
    kind, body = platform.get("kind"), platform["data"]
    if kind == "tdx":
        return DstackEvidence(platform="tdx", quote=_as_bytes(body.get("quote")))
    if kind != "sev-snp":
        raise UnsupportedTeeError(f"unsupported dstack platform {kind!r}")
    stack_data = stack.get("data")
    if not isinstance(stack_data, dict) or not isinstance(body.get("mr_config"), str):
        _fail("malformed dstack attestation")
    return DstackEvidence(
        "sev-snp",
        _as_bytes(stack_data.get("report_data"), 64),
        _as_bytes(body.get("report")),
        [_as_bytes(c) for c in body.get("cert_chain", [])],
        body["mr_config"],
    )


def decode_dstack_attestation(encoded: str) -> DstackEvidence:
    """Decode the hex ``dstack_attestation`` field (SCALE V0 or MessagePack V1)."""
    if not isinstance(encoded, str) or not encoded:
        _fail("dstack_attestation must be a non-empty hex string")
    if len(encoded) > MAX_ATTESTATION_HEX:
        _fail("dstack_attestation exceeds size limit")
    try:
        data = bytes.fromhex(encoded)
    except ValueError:
        _fail("dstack_attestation is not valid hex")
    if data[:1] == b"\x00":
        return _decode_scale(data)
    if data[:1] and (0x80 <= data[0] <= 0x8F or data[0] in (0xDE, 0xDF)):
        return _decode_msgpack(data)
    _fail("unknown dstack attestation format")


def verify_dstack_snp(evidence: DstackEvidence, options: Optional[SnpOptions] = None) -> SnpResult:
    """Verify SNP dstack evidence, and that the stack and the hardware agree on report_data."""
    if evidence.platform != "sev-snp":
        _fail("not SEV-SNP evidence")
    result = verify_snp_evidence(evidence.report, evidence.cert_chain, evidence.mr_config, options)
    if result.report_data != evidence.report_data:
        _fail("SNP report_data does not match the dstack report_data")
    return result


def load_min_tcb(value: str) -> dict:
    """Read a minimum-TCB input: inline JSON or a path to a JSON file."""
    text = value.strip()
    if not text.startswith("{"):
        with open(text, encoding="utf-8") as handle:
            text = handle.read()
    try:
        return json.loads(text)
    except ValueError:
        _fail("minimum TCB must be a JSON object")
