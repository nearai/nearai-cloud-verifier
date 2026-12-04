/**
 * AMD SEV-SNP evidence verification for dstack attestations.
 *
 * Verifies, offline except for AMD KDS collateral:
 *  - the VCEK -> ASK -> ARK certificate chain (the ARK is pinned in snp_roots),
 *  - the report signature,
 *  - the binding between the report and the VCEK (chip id, TCB),
 *  - the guest policy (no debug, no migration agent), VMPL 0 and the signing key,
 *  - a minimum TCB per product (optional input),
 *  - that HOST_DATA binds the mr_config document that names the compose hash,
 *  - optionally, that the launch measurement is one of the caller's approved values.
 *
 * The caller checks report_data against the request nonce and signing key with the same
 * function the Intel TDX path uses.
 *
 * Collateral comes from AMD KDS. Pass `fetch` to supply it yourself (tests do).
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import { Buffer } from 'buffer';

import { AMD_CHAINS } from './snp_roots';

export const KDS_BASE = 'https://kdsintf.amd.com/vcek/v1';
export const MAX_ATTESTATION_HEX = 20 * 1024 * 1024;
const MAX_COLLATERAL_BYTES = 1024 * 1024;

const REPORT_LEN = 0x4a0;
const SIGNED_LEN = 0x2a0;
const HOST_DATA_DOMAIN = Buffer.from('dstack-mr-config-v3:\x00', 'latin1');

export type Product = 'milan' | 'genoa' | 'turin';
const PRODUCTS: readonly string[] = ['milan', 'genoa', 'turin'];
const KDS_NAMES: Record<Product, string> = { milan: 'Milan', genoa: 'Genoa', turin: 'Turin' };

const OID_RSA_PSS = '1.2.840.113549.1.1.10';
const OID_MGF1 = '1.2.840.113549.1.1.8';
const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const OID_ECDSA_SHA384 = '1.2.840.10045.4.3.3';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
// VCEK extensions (AMD KDS interface specification).
const OID_BOOTLOADER = '1.3.6.1.4.1.3704.1.3.1';
const OID_TEE = '1.3.6.1.4.1.3704.1.3.2';
const OID_SNP = '1.3.6.1.4.1.3704.1.3.3';
const OID_UCODE = '1.3.6.1.4.1.3704.1.3.8';
const OID_FMC = '1.3.6.1.4.1.3704.1.3.9';
const OID_HWID = '1.3.6.1.4.1.3704.1.4';

// Certificate table GUIDs (Linux SNP guest driver / hypervisor extended report).
const GUID_ASK = '4ab7b379-bbac-4fe4-a02f-05aef327c782';
const GUID_VCEK = '63da758d-e664-4564-adc5-f4b93be8accd';
const GUID_VLEK = 'a8074bc2-a25a-483e-aae6-39c045a0b8a1';

const TCB_COMPONENTS = ['bootloader', 'tee', 'snp', 'microcode'] as const;

export class SnpVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SnpVerificationError';
  }
}

/** The report names a TEE this verifier does not implement. */
export class UnsupportedTeeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedTeeError';
  }
}

function fail(message: string): never {
  throw new SnpVerificationError(message);
}

// ---------------------------------------------------------------------------- DER

interface Tlv {
  tag: number;
  value: Buffer;
  raw: Buffer;
}

function readTlv(data: Buffer, offset = 0): [Tlv, number] {
  if (offset + 2 > data.length) fail('truncated DER');
  const tag = data[offset];
  let length = data[offset + 1];
  let pos = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || pos + count > data.length) fail('unsupported DER length');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + data[pos + i];
    pos += count;
  }
  if (pos + length > data.length) fail('truncated DER');
  const end = pos + length;
  return [{ tag, value: data.subarray(pos, end), raw: data.subarray(offset, end) }, end];
}

function children(value: Buffer): Tlv[] {
  const items: Tlv[] = [];
  let offset = 0;
  while (offset < value.length) {
    const [item, next] = readTlv(value, offset);
    items.push(item);
    offset = next;
  }
  return items;
}

function parseExact(data: Buffer): Tlv {
  const [item, end] = readTlv(data);
  if (end !== data.length) fail('trailing bytes after DER structure');
  return item;
}

function decodeOid(value: Buffer): string {
  if (value.length === 0 || value[value.length - 1] & 0x80) fail('malformed OID');
  const arcs: number[] = [];
  let number = 0;
  for (const byte of value) {
    number = number * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(number);
      number = 0;
    }
  }
  const first = arcs[0];
  const head = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  return [...head, ...arcs.slice(1)].join('.');
}

/** DER INTEGER as a big-endian magnitude (must be non-negative). */
function derIntBytes(item: Tlv): Buffer {
  if (item.tag !== 0x02 || item.value.length === 0 || item.value[0] & 0x80) fail('expected non-negative DER INTEGER');
  let start = 0;
  while (start < item.value.length - 1 && item.value[start] === 0) start++;
  return item.value.subarray(start);
}

function derInt(item: Tlv): number {
  const bytes = derIntBytes(item);
  if (bytes.length > 6) fail('DER INTEGER too large');
  return bytes.readUIntBE(0, bytes.length);
}

function derU8(value: Buffer): number {
  const number = derInt(parseExact(value));
  if (number > 255) fail('TCB component out of range');
  return number;
}

function derTime(item: Tlv): number {
  let text = item.value.toString('latin1');
  if (item.tag === 0x17 && /^\d{12}Z$/.test(text)) {
    const yy = parseInt(text.slice(0, 2), 10);
    text = `${yy >= 50 ? 1900 + yy : 2000 + yy}${text.slice(2)}`;
  } else if (!(item.tag === 0x18 && /^\d{14}Z$/.test(text))) {
    fail('unsupported DER time');
  }
  const n = (a: number, b: number) => parseInt(text.slice(a, b), 10);
  return Math.floor(Date.UTC(n(0, 4), n(4, 6) - 1, n(6, 8), n(8, 10), n(10, 12), n(12, 14)) / 1000);
}

type SigKind = 'ecdsa' | 'rsa-pss';

/** Accept only ECDSA/SHA-384 or RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt. */
function checkSignatureAlgorithm(alg: Tlv): SigKind {
  try {
    const parts = children(alg.value);
    if (alg.tag !== 0x30 || parts.length === 0 || parts[0].tag !== 0x06) fail('malformed signature algorithm');
    const oid = decodeOid(parts[0].value);
    if (oid === OID_ECDSA_SHA384 && parts.length === 1) return 'ecdsa';
    if (oid === OID_RSA_PSS && parts.length === 2 && parts[1].tag === 0x30) {
      const fields = new Map<number, Tlv>();
      for (const item of children(parts[1].value)) fields.set(item.tag, item);
      const hashOid = (item: Tlv) => decodeOid(children(children(item.value)[0].value)[0].value);
      const mgf = fields.has(0xa1) ? children(children(fields.get(0xa1)!.value)[0].value) : [];
      const ok =
        fields.has(0xa0) &&
        hashOid(fields.get(0xa0)!) === OID_SHA384 &&
        mgf.length === 2 &&
        decodeOid(mgf[0].value) === OID_MGF1 &&
        decodeOid(children(mgf[1].value)[0].value) === OID_SHA384 &&
        fields.has(0xa2) &&
        derInt(children(fields.get(0xa2)!.value)[0]) === 48 &&
        (!fields.has(0xa3) || derInt(children(fields.get(0xa3)!.value)[0]) === 1);
      if (ok) return 'rsa-pss';
    }
  } catch (e) {
    if (e instanceof SnpVerificationError) throw e;
  }
  return fail('unsupported signature algorithm');
}

function verifySigned(spki: Buffer, alg: Tlv, tbs: Buffer, signature: Buffer): void {
  const kind = checkSignatureAlgorithm(alg);
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    return fail('unusable issuer public key');
  }
  let ok = false;
  try {
    if (kind === 'ecdsa') {
      if (key.asymmetricKeyType !== 'ec') fail('signature algorithm does not match the issuer key');
      ok = crypto.verify('sha384', tbs, key, signature);
    } else {
      if (key.asymmetricKeyType !== 'rsa') fail('signature algorithm does not match the issuer key');
      ok = crypto.verify(
        'sha384',
        tbs,
        { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 },
        signature,
      );
    }
  } catch (e) {
    if (e instanceof SnpVerificationError) throw e;
    ok = false;
  }
  if (!ok) fail('certificate or CRL signature is invalid');
}

// ------------------------------------------------------------------------- X.509

interface Cert {
  der: Buffer;
  tbs: Buffer;
  outerAlg: Tlv;
  signature: Buffer;
  serial: string;
  issuer: Buffer;
  subject: Buffer;
  notBefore: number;
  notAfter: number;
  spki: Buffer;
  extensions: Map<string, { critical: boolean; value: Buffer }>;
}

function bitString(item: Tlv): Buffer {
  if (item.tag !== 0x03 || item.value.length === 0 || item.value[0] !== 0) fail('malformed BIT STRING');
  return item.value.subarray(1);
}

function parseExtensions(items: Tlv[]): Map<string, { critical: boolean; value: Buffer }> {
  const result = new Map<string, { critical: boolean; value: Buffer }>();
  for (const ext of items) {
    const parts = children(ext.value);
    if (ext.tag !== 0x30 || (parts.length !== 2 && parts.length !== 3) || parts[0].tag !== 0x06) fail('malformed extension');
    const critical = parts.length === 3 && !(parts[1].value.length === 1 && parts[1].value[0] === 0);
    const octets = parts[parts.length - 1];
    if (octets.tag !== 0x04) fail('malformed extension');
    const oid = decodeOid(parts[0].value);
    if (result.has(oid)) fail('duplicate certificate extension');
    result.set(oid, { critical, value: octets.value });
  }
  return result;
}

function parseCert(der: Buffer): Cert {
  const cert = parseExact(der);
  const top = children(cert.value);
  if (cert.tag !== 0x30 || top.length !== 3) fail('malformed certificate');
  const tbs = top[0];
  const fields = children(tbs.value);
  const index = fields.length > 0 && fields[0].tag === 0xa0 ? 1 : 0;
  if (fields.length < index + 6) fail('malformed certificate');
  const [serial, innerAlg, issuer, validity, subject, spki] = fields.slice(index, index + 6);
  if (!innerAlg.raw.equals(top[1].raw)) fail('certificate signature algorithm mismatch');
  const times = children(validity.value);
  if (times.length !== 2) fail('malformed validity');
  let extensions = new Map<string, { critical: boolean; value: Buffer }>();
  for (const extra of fields.slice(index + 6)) {
    if (extra.tag === 0xa3) extensions = parseExtensions(children(parseExact(extra.value).value));
  }
  return {
    der,
    tbs: tbs.raw,
    outerAlg: top[1],
    signature: bitString(top[2]),
    serial: derIntBytes(serial).toString('hex'),
    issuer: issuer.raw,
    subject: subject.raw,
    notBefore: derTime(times[0]),
    notAfter: derTime(times[1]),
    spki: spki.raw,
    extensions,
  };
}

function extension(cert: Cert, oid: string): Buffer {
  const ext = cert.extensions.get(oid);
  if (!ext) fail(`certificate lacks extension ${oid}`);
  return ext.value;
}

function isCa(cert: Cert): boolean {
  const ext = cert.extensions.get(OID_BASIC_CONSTRAINTS);
  if (!ext) return false;
  const parts = children(parseExact(ext.value).value);
  return parts.length > 0 && parts[0].tag === 0x01 && !(parts[0].value.length === 1 && parts[0].value[0] === 0);
}

function verifyCert(cert: Cert, issuer: Cert): void {
  verifySigned(issuer.spki, cert.outerAlg, cert.tbs, cert.signature);
}

function pemToDer(pem: Buffer | string): Buffer[] {
  const text = typeof pem === 'string' ? pem : pem.toString('latin1');
  const blocks = [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)];
  return blocks.map((m) => Buffer.from(m[1].replace(/\s+/g, ''), 'base64'));
}

function certificateDer(data: Buffer): Buffer {
  if (data.toString('latin1').trimStart().startsWith('-----BEGIN CERTIFICATE-----')) {
    const blocks = pemToDer(data);
    if (blocks.length !== 1) fail('expected one PEM certificate');
    return blocks[0];
  }
  return data;
}

// ------------------------------------------------------------------------ anchors

export interface Anchor {
  product: string;
  ark: Cert;
  ask: Cert;
}

function makeAnchor(product: string, askDer: Buffer, arkDer: Buffer): Anchor {
  const ark = parseCert(arkDer);
  const ask = parseCert(askDer);
  if (!(isCa(ark) && isCa(ask)) || !ark.subject.equals(ark.issuer) || !ask.issuer.equals(ark.subject)) {
    fail('invalid AMD ASK/ARK pair');
  }
  verifyCert(ark, ark);
  verifyCert(ask, ark);
  return { product, ark, ask };
}

/** Build a trust anchor from PEM certificates (tests inject their own roots this way). */
export function anchorFromPem(product: string, askPem: string, arkPem: string): Anchor {
  return makeAnchor(product, certificateDer(Buffer.from(askPem)), certificateDer(Buffer.from(arkPem)));
}

let pinned: Record<string, Anchor> | undefined;

/** The AMD ASK/ARK pairs pinned in snp_roots, validated on first use. */
export function pinnedAnchors(): Record<string, Anchor> {
  if (!pinned) {
    const anchors: Record<string, Anchor> = {};
    for (const [product, pem] of Object.entries(AMD_CHAINS)) {
      const [askDer, arkDer] = pemToDer(pem);
      anchors[product] = makeAnchor(product, askDer, arkDer);
    }
    pinned = anchors;
  }
  return pinned;
}

// -------------------------------------------------------------------------- report

export interface SnpReport {
  raw: Buffer;
  version: number;
  policy: bigint;
  vmpl: number;
  platInfo: bigint;
  keyInfo: number;
  reportData: Buffer;
  measurement: Buffer;
  hostData: Buffer;
  reportedTcbRaw: Buffer;
  committedTcbRaw: Buffer;
  launchTcbRaw: Buffer;
  cpuid: [number, number, number];
  chipId: Buffer;
  sigAlgo: number;
}

export function parseReport(report: Buffer): SnpReport {
  if (report.length !== REPORT_LEN) fail('invalid SNP report length');
  const version = report.readUInt32LE(0);
  // The signed CPUID (family, model, stepping) first appears in version 3. It selects the
  // product and therefore the AMD roots, so older reports are refused.
  if (version < 3 || version > 5) fail(`unsupported SNP report version ${version}; version 3 or later is required`);
  return {
    raw: report,
    version,
    policy: report.readBigUInt64LE(0x08),
    vmpl: report.readUInt32LE(0x30),
    sigAlgo: report.readUInt32LE(0x34),
    platInfo: report.readBigUInt64LE(0x40),
    keyInfo: report.readUInt32LE(0x48),
    reportData: report.subarray(0x50, 0x90),
    measurement: report.subarray(0x90, 0xc0),
    hostData: report.subarray(0xc0, 0xe0),
    reportedTcbRaw: report.subarray(0x180, 0x188),
    committedTcbRaw: report.subarray(0x1e0, 0x1e8),
    launchTcbRaw: report.subarray(0x1f0, 0x1f8),
    cpuid: [report[0x188], report[0x189], report[0x18a]],
    chipId: report.subarray(0x1a0, 0x1e0),
  };
}

const bit = (value: bigint | number, n: number): boolean => ((BigInt(value) >> BigInt(n)) & 1n) === 1n;

export function productFromCpuid(cpuid: [number, number, number]): Product {
  const [family, model] = cpuid;
  if (family === 0x19 && model <= 0x0f) return 'milan';
  if (family === 0x19 && ((model >= 0x10 && model <= 0x1f) || (model >= 0xa0 && model <= 0xaf))) return 'genoa';
  if (family === 0x1a && model <= 0x11) return 'turin';
  return fail(`unsupported AMD CPU (family 0x${family.toString(16)}, model 0x${model.toString(16)})`);
}

export type Tcb = { bootloader: number; tee: number; snp: number; microcode: number; fmc?: number };

/** Decode an 8-byte TCB_VERSION. Turin carries an FMC component and a different layout. */
export function parseTcb(raw: Buffer, product: Product): Tcb {
  if (product === 'turin') {
    return { fmc: raw[0], bootloader: raw[1], tee: raw[2], snp: raw[3], microcode: raw[7] };
  }
  return { bootloader: raw[0], tee: raw[1], snp: raw[6], microcode: raw[7] };
}

// ----------------------------------------------------------------------- collateral

export type Fetch = (url: string) => Promise<Buffer>;

/** Fetch public AMD KDS collateral over HTTPS. */
export const defaultFetch: Fetch = async (url) => {
  if (!url.startsWith(`${KDS_BASE}/`)) fail('refusing to fetch collateral outside AMD KDS');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) fail(`AMD KDS returned HTTP ${response.status}`);
    const body = Buffer.from(await response.arrayBuffer());
    if (body.length > MAX_COLLATERAL_BYTES) fail('collateral exceeds size limit');
    return body;
  } finally {
    clearTimeout(timer);
  }
};

export function vcekUrl(product: Product, report: SnpReport): string {
  const tcb = parseTcb(report.reportedTcbRaw, product);
  const chip = product === 'turin' ? report.chipId.subarray(0, 8) : report.chipId;
  let url =
    `${KDS_BASE}/${KDS_NAMES[product]}/${chip.toString('hex')}?blSPL=${tcb.bootloader}` +
    `&teeSPL=${tcb.tee}&snpSPL=${tcb.snp}&ucodeSPL=${tcb.microcode}`;
  if (tcb.fmc !== undefined) url += `&fmcSPL=${tcb.fmc}`;
  return url;
}

function guidString(bytes: Buffer): string {
  const h = bytes.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function certificateTable(table: Buffer): [Buffer, Buffer] {
  let ask: Buffer | undefined;
  let vcek: Buffer | undefined;
  for (let offset = 0; offset + 24 <= table.length; offset += 24) {
    const entry = table.subarray(offset, offset + 24);
    if (entry.equals(Buffer.alloc(24))) {
      if (!ask || !vcek) fail('SNP certificate table lacks the ASK or VCEK');
      return [ask, vcek];
    }
    const guid = guidString(entry.subarray(0, 16));
    const start = entry.readUInt32LE(16);
    const size = entry.readUInt32LE(20);
    if (start < 24 || size === 0 || start + size > table.length) fail('invalid SNP certificate range');
    const data = table.subarray(start, start + size);
    if (guid === GUID_ASK) {
      if (ask) fail('duplicate SNP ASK');
      ask = data;
    } else if (guid === GUID_VCEK) {
      if (vcek) fail('duplicate SNP VCEK');
      vcek = data;
    } else if (guid === GUID_VLEK) {
      fail('VLEK-signed reports are not supported');
    }
  }
  return fail('unterminated SNP certificate table');
}

// ----------------------------------------------------------------------------- CRL

/** The ASK must not be on the current ARK-signed revocation list. */
export function checkCrl(anchor: Anchor, der: Buffer, now: number): void {
  const crl = parseExact(der);
  const top = children(crl.value);
  if (crl.tag !== 0x30 || top.length !== 3) fail('malformed AMD CRL');
  const tbs = children(top[0].value);
  let index = tbs.length > 0 && tbs[0].tag === 0x02 ? 1 : 0;
  if (tbs.length < index + 3) fail('malformed AMD CRL');
  const [innerAlg, issuer, thisUpdate] = tbs.slice(index, index + 3);
  index += 3;
  let nextUpdate: Tlv | undefined;
  if (index < tbs.length && (tbs[index].tag === 0x17 || tbs[index].tag === 0x18)) {
    nextUpdate = tbs[index];
    index += 1;
  }
  const revoked: string[] = [];
  let critical = false;
  for (const extra of tbs.slice(index)) {
    if (extra.tag === 0x30) {
      for (const entry of children(extra.value)) {
        const parts = children(entry.value);
        if (parts.length < 2) fail('malformed AMD CRL entry');
        revoked.push(derIntBytes(parts[0]).toString('hex'));
        if (parts.length === 3) {
          for (const ext of parseExtensions(children(parts[2].value)).values()) critical ||= ext.critical;
        }
      }
    } else if (extra.tag === 0xa0) {
      for (const ext of parseExtensions(children(parseExact(extra.value).value)).values()) critical ||= ext.critical;
    } else {
      fail('malformed AMD CRL');
    }
  }
  if (!innerAlg.raw.equals(top[1].raw) || !issuer.raw.equals(anchor.ark.subject)) {
    fail('invalid AMD CRL issuer or encoding');
  }
  verifySigned(anchor.ark.spki, top[1], top[0].raw, bitString(top[2]));
  if (!nextUpdate || !(derTime(thisUpdate) <= now && now < derTime(nextUpdate))) fail('AMD CRL is not current');
  if (critical) fail('unsupported critical AMD CRL extension');
  if (revoked.includes(anchor.ask.serial)) fail('AMD ASK is revoked');
}

// ------------------------------------------------------------------------ the check

/** Minimum security versions per product, e.g. {milan: {bootloader: 4, tee: 0, snp: 22, microcode: 209}}. */
export type MinTcb = Record<string, Partial<Tcb>>;

/**
 * Inputs of the SNP verification.
 *
 * `minTcb`: when given, the reported, committed and launch TCBs must all meet the minimum of the
 * report's product, and a product without an entry fails. Turin also needs `fmc`. When omitted,
 * no minimum is enforced and `SnpResult.tcbFloorEnforced` is false.
 *
 * `allowedMeasurements`: approved launch measurements (48-byte hex). When given, the report's
 * measurement must be one of them.
 *
 * `fetch(url)` supplies AMD KDS collateral. `now` is a unix time. `anchors` replaces the pinned
 * AMD roots (tests only).
 */
export interface SnpOptions {
  minTcb?: MinTcb | null;
  allowedMeasurements?: string[] | null;
  fetch?: Fetch;
  now?: number;
  anchors?: Record<string, Anchor>;
}

export interface SnpResult {
  product: Product;
  reportData: Buffer;
  measurement: string;
  chipId: string;
  reportedTcb: Tcb;
  tcbFloorEnforced: boolean;
  tcbStatus: 'UpToDate' | 'Unchecked';
  measurementAllowed: boolean | null;
  composeHash: string;
  keyProvider: string | null;
  mrConfig: Record<string, unknown>;
  hostData: string;
}

export function hostDataForDocument(document: string): Buffer {
  return crypto.createHash('sha256').update(HOST_DATA_DOMAIN).update(Buffer.from(document, 'utf8')).digest();
}

function meets(tcb: Tcb, minimum: Partial<Tcb>): boolean {
  return [...TCB_COMPONENTS, 'fmc' as const].every((name) => (tcb[name] ?? 0) >= (minimum[name] ?? 0));
}

function normalizeMinTcb(minTcb: MinTcb): Record<string, Partial<Tcb>> {
  const normalized: Record<string, Partial<Tcb>> = {};
  const allowed = new Set<string>([...TCB_COMPONENTS, 'fmc']);
  for (const [product, entry] of Object.entries(minTcb)) {
    const key = product.toLowerCase();
    if (!PRODUCTS.includes(key) || typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      fail(`invalid minimum TCB entry '${product}'`);
    }
    if (Object.keys(entry).some((name) => !allowed.has(name))) fail(`unknown minimum TCB component for ${product}`);
    if (key === 'turin' && !('fmc' in entry)) fail('Turin requires a minimum FMC version');
    for (const [name, value] of Object.entries(entry)) {
      if (!Number.isInteger(value) || (value as number) < 0 || (value as number) > 255) {
        fail(`invalid minimum TCB value for ${product}.${name}`);
      }
    }
    normalized[key] = { ...entry };
  }
  return normalized;
}

function sameTcb(a: Tcb, b: Tcb): boolean {
  return [...TCB_COMPONENTS, 'fmc' as const].every((name) => a[name] === b[name]);
}

/** Verify one SNP report. Rejects with SnpVerificationError on any failure. */
export async function verifySnpEvidence(
  reportBytes: Buffer,
  certChain: Buffer[],
  mrConfig: string,
  options: SnpOptions = {},
): Promise<SnpResult> {
  const fetchCollateral = options.fetch ?? defaultFetch;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const minTcb = options.minTcb ? normalizeMinTcb(options.minTcb) : null;

  const report = parseReport(reportBytes);
  if (report.sigAlgo !== 1) fail('unsupported report signature algorithm');
  const product = productFromCpuid(report.cpuid);
  const anchors = options.anchors ?? pinnedAnchors();
  const pinnedAnchor = anchors[product];
  if (!pinnedAnchor) fail(`no trust anchor for ${product}`);
  const base = `${KDS_BASE}/${KDS_NAMES[product]}`;

  // Certificates: fetched from KDS, or supplied by the guest as an ASK/VCEK pair or as the
  // kernel's certificate table.
  let askDer: Buffer;
  let vcekDer: Buffer;
  if (certChain.length === 0) {
    const chain = pemToDer(await fetchCollateral(`${base}/cert_chain`));
    if (chain.length === 0) fail('KDS returned no ASK');
    askDer = chain[0];
    vcekDer = certificateDer(await fetchCollateral(vcekUrl(product, report)));
  } else if (certChain.length === 2) {
    askDer = certificateDer(certChain[0]);
    vcekDer = certificateDer(certChain[1]);
  } else if (certChain.length === 1) {
    const [askRaw, vcekRaw] = certificateTable(certChain[0]);
    askDer = certificateDer(askRaw);
    vcekDer = certificateDer(vcekRaw);
  } else {
    return fail('invalid SNP certificate chain');
  }

  // AMD may rotate the ASK; the ARK that signs it is always the pinned one.
  const anchor = askDer.equals(pinnedAnchor.ask.der) ? pinnedAnchor : makeAnchor(product, askDer, pinnedAnchor.ark.der);
  const vcek = parseCert(vcekDer);
  if (!vcek.issuer.equals(anchor.ask.subject)) fail('VCEK was not issued by the ASK');
  verifyCert(vcek, anchor.ask);
  for (const cert of [vcek, anchor.ask, anchor.ark]) {
    if (!(cert.notBefore <= now && now <= cert.notAfter)) fail('certificate is outside its validity period');
  }
  checkCrl(anchor, await fetchCollateral(`${base}/crl`), now);

  // Report signature: ECDSA P-384 / SHA-384 over [0, 0x2A0), r and s little-endian.
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: vcek.spki, format: 'der', type: 'spki' });
  } catch {
    return fail('unusable VCEK public key');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') {
    fail('VCEK key is not P-384');
  }
  const sig = report.raw.subarray(SIGNED_LEN, SIGNED_LEN + 144);
  if (sig.subarray(48, 72).some((b) => b !== 0) || sig.subarray(72 + 48, 144).some((b) => b !== 0)) {
    fail('malformed report signature');
  }
  const rs = Buffer.concat([Buffer.from(sig.subarray(0, 48)).reverse(), Buffer.from(sig.subarray(72, 72 + 48)).reverse()]);
  const signatureOk = crypto.verify(
    'sha384',
    report.raw.subarray(0, SIGNED_LEN),
    { key, dsaEncoding: 'ieee-p1363' },
    rs,
  );
  if (!signatureOk) fail('report signature is invalid');

  // The report is authentic. It must belong to this VCEK: one chip at one TCB.
  const reported = parseTcb(report.reportedTcbRaw, product);
  const hwid = extension(vcek, OID_HWID);
  const validLen = (n: number) => n === 64 || (product === 'turin' && n === 8);
  let chip: Buffer;
  if (validLen(hwid.length)) {
    chip = hwid;
  } else if (hwid.length >= 2 && hwid[0] === 0x04 && hwid[1] === hwid.length - 2 && validLen(hwid[1])) {
    chip = hwid.subarray(2);
  } else {
    return fail('unexpected VCEK HWID encoding');
  }
  if (report.chipId.equals(Buffer.alloc(64)) || !report.chipId.subarray(0, chip.length).equals(chip)) {
    fail('VCEK was issued for a different chip');
  }
  const certTcb: Tcb = {
    bootloader: derU8(extension(vcek, OID_BOOTLOADER)),
    tee: derU8(extension(vcek, OID_TEE)),
    snp: derU8(extension(vcek, OID_SNP)),
    microcode: derU8(extension(vcek, OID_UCODE)),
  };
  if (reported.fmc !== undefined) certTcb.fmc = derU8(extension(vcek, OID_FMC));
  if (!sameTcb(certTcb, reported)) fail('VCEK was issued for a different TCB');

  // Guest policy and signing key.
  if (bit(report.policy, 19)) fail('guest policy allows debugging');
  if (bit(report.policy, 18)) fail('guest policy allows a migration agent');
  const signingKey = (report.keyInfo >> 2) & 7;
  if (report.vmpl !== 0 || signingKey !== 0 || bit(report.keyInfo, 1)) {
    fail('report is not a VMPL0 report signed by an unmasked VCEK');
  }
  if (
    (bit(report.platInfo, 0) && !bit(report.policy, 16)) ||
    (bit(report.policy, 23) && !bit(report.platInfo, 3)) ||
    (bit(report.policy, 24) && !bit(report.platInfo, 4))
  ) {
    fail('platform does not satisfy the guest policy');
  }

  // Minimum TCB (reported, committed and launch).
  if (minTcb) {
    const floor = minTcb[product];
    if (!floor) fail(`no minimum TCB configured for ${product}`);
    for (const raw of [report.reportedTcbRaw, report.committedTcbRaw, report.launchTcbRaw]) {
      if (!meets(parseTcb(raw, product), floor)) fail('SNP firmware is below the configured minimum');
    }
  }

  // HOST_DATA binds the exact mr_config document, which names the compose hash.
  if (!hostDataForDocument(mrConfig).equals(report.hostData)) fail('HOST_DATA does not match mr_config');
  let document: Record<string, unknown>;
  let composeHash: Buffer;
  try {
    document = JSON.parse(mrConfig);
    composeHash = Buffer.from(document.compose_hash as string, 'hex');
  } catch {
    return fail('mr_config is not a valid dstack document');
  }
  if (typeof document !== 'object' || document === null || Array.isArray(document)) {
    fail('mr_config is not a valid dstack document');
  }
  if (document.version !== 3 || composeHash.length !== 32 || composeHash.toString('hex') !== document.compose_hash) {
    fail('unsupported mr_config document');
  }

  const measurement = report.measurement.toString('hex');
  let allowed: boolean | null = null;
  if (options.allowedMeasurements) {
    const set = new Set(options.allowedMeasurements.map((m) => m.trim().toLowerCase().replace(/^0x/, '')));
    allowed = set.has(measurement);
    if (!allowed) fail('launch measurement is not in the approved list');
  }

  return {
    product,
    reportData: Buffer.from(report.reportData),
    measurement,
    chipId: report.chipId.toString('hex'),
    reportedTcb: reported,
    tcbFloorEnforced: minTcb !== null,
    tcbStatus: minTcb !== null ? 'UpToDate' : 'Unchecked',
    measurementAllowed: allowed,
    composeHash: composeHash.toString('hex'),
    keyProvider: typeof document.key_provider === 'string' ? document.key_provider : null,
    mrConfig: document,
    hostData: report.hostData.toString('hex'),
  };
}

// ------------------------------------------------------------- dstack attestation

export interface DstackEvidence {
  platform: 'sev-snp' | 'tdx';
  reportData?: Buffer;
  // SNP
  report?: Buffer;
  certChain: Buffer[];
  mrConfig?: string;
  // TDX
  quote?: Buffer;
}

class ScaleReader {
  pos = 0;
  constructor(private data: Buffer) {}

  take(n: number): Buffer {
    if (n < 0 || this.pos + n > this.data.length) fail('truncated SCALE attestation');
    const out = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  compact(): number {
    const first = this.take(1)[0];
    const mode = first & 3;
    if (mode === 0) return first >> 2;
    if (mode === 1) return (first | (this.take(1)[0] << 8)) >> 2;
    if (mode === 2) return ((first | (this.take(3).readUIntLE(0, 3) * 256)) >>> 2);
    const count = (first >> 2) + 4;
    if (count > 4) fail('SCALE length too large');
    return this.take(count).readUIntLE(0, count);
  }

  bytesVec(): Buffer {
    return this.take(this.compact());
  }

  string(): string {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(this.bytesVec());
    } catch {
      return fail('invalid SCALE string');
    }
  }
}

function decodeScale(data: Buffer): DstackEvidence {
  const reader = new ScaleReader(data);
  reader.take(1); // version 0
  const kind = reader.take(1)[0];
  if (kind === 0) {
    // TDX: only the quote is needed. Its report_data and measurements are in the quote.
    return { platform: 'tdx', quote: Buffer.from(reader.bytesVec()), certChain: [] };
  }
  if (kind !== 3) throw new UnsupportedTeeError(`unsupported dstack platform (SCALE kind ${kind})`);
  const report = Buffer.from(reader.bytesVec());
  const certChain: Buffer[] = [];
  for (let n = reader.compact(); n > 0; n--) certChain.push(Buffer.from(reader.bytesVec()));
  const mrConfig = reader.string();
  for (let n = reader.compact(); n > 0; n--) {
    // runtime events: not hardware-bound on SNP
    reader.string();
    reader.bytesVec();
  }
  const reportData = Buffer.from(reader.take(64));
  reader.string(); // config
  if (reader.pos !== data.length) fail('trailing SCALE attestation data');
  return { platform: 'sev-snp', reportData, report, certChain, mrConfig };
}

type MsgValue = null | boolean | number | string | Buffer | MsgValue[] | { [key: string]: MsgValue };

class MsgPackReader {
  pos = 0;
  constructor(private data: Buffer) {}

  take(n: number): Buffer {
    if (this.pos + n > this.data.length) fail('truncated MessagePack attestation');
    const out = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  uint(n: number): number {
    const bytes = this.take(n);
    if (n === 8) {
      const big = bytes.readBigUInt64BE(0);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) fail('MessagePack integer too large');
      return Number(big);
    }
    return bytes.readUIntBE(0, n);
  }

  text(n: number): string {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(this.take(n));
    } catch {
      return fail('invalid MessagePack string');
    }
  }

  array(n: number, depth: number): MsgValue[] {
    const out: MsgValue[] = [];
    for (let i = 0; i < n; i++) out.push(this.value(depth + 1));
    return out;
  }

  map(n: number, depth: number): { [key: string]: MsgValue } {
    const out: { [key: string]: MsgValue } = Object.create(null);
    for (let i = 0; i < n; i++) {
      const key = this.value(depth + 1);
      if (typeof key !== 'string' || key in out) fail('invalid MessagePack map');
      out[key] = this.value(depth + 1);
    }
    return out;
  }

  value(depth = 0): MsgValue {
    if (depth > 16) fail('MessagePack nesting too deep');
    const b = this.take(1)[0];
    if (b <= 0x7f) return b;
    if (b >= 0xe0) return b - 256;
    if (b >= 0x80 && b <= 0x8f) return this.map(b & 0x0f, depth);
    if (b >= 0x90 && b <= 0x9f) return this.array(b & 0x0f, depth);
    if (b >= 0xa0 && b <= 0xbf) return this.text(b & 0x1f);
    if (b === 0xc0) return null;
    if (b === 0xc2) return false;
    if (b === 0xc3) return true;
    if (b >= 0xc4 && b <= 0xc6) return Buffer.from(this.take(this.uint(1 << (b - 0xc4))));
    if (b >= 0xcc && b <= 0xcf) return this.uint(1 << (b - 0xcc));
    if (b >= 0xd0 && b <= 0xd3) {
      const width = 1 << (b - 0xd0);
      return width === 8 ? Number(this.take(8).readBigInt64BE(0)) : this.take(width).readIntBE(0, width);
    }
    if (b >= 0xd9 && b <= 0xdb) return this.text(this.uint(1 << (b - 0xd9)));
    if (b === 0xdc || b === 0xdd) return this.array(this.uint(b === 0xdc ? 2 : 4), depth);
    if (b === 0xde || b === 0xdf) return this.map(this.uint(b === 0xde ? 2 : 4), depth);
    return fail('unsupported MessagePack type');
  }
}

function asBytes(value: MsgValue | undefined, length?: number): Buffer {
  let bytes: Buffer | undefined;
  if (Buffer.isBuffer(value)) bytes = value;
  else if (Array.isArray(value) && value.every((v) => typeof v === 'number' && v >= 0 && v <= 255)) {
    bytes = Buffer.from(value as number[]);
  }
  if (!bytes || (length !== undefined && bytes.length !== length)) fail('malformed MessagePack byte field');
  return bytes;
}

function isMap(value: MsgValue | undefined): value is { [key: string]: MsgValue } {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !Buffer.isBuffer(value);
}

function decodeMsgPack(data: Buffer): DstackEvidence {
  const reader = new MsgPackReader(data);
  const envelope = reader.value();
  if (reader.pos !== data.length) fail('trailing MessagePack attestation data');
  if (!isMap(envelope) || envelope.version !== 1) fail('unsupported dstack attestation version');
  const { stack, platform } = envelope;
  if (!isMap(stack) || stack.kind !== 'dstack') throw new UnsupportedTeeError('unsupported dstack stack');
  if (!isMap(platform) || !isMap(platform.data)) fail('malformed dstack platform');
  const body = platform.data;
  if (platform.kind === 'tdx') {
    return { platform: 'tdx', quote: asBytes(body.quote), certChain: [] };
  }
  if (platform.kind !== 'sev-snp') throw new UnsupportedTeeError(`unsupported dstack platform '${String(platform.kind)}'`);
  if (!isMap(stack.data) || typeof body.mr_config !== 'string') fail('malformed dstack attestation');
  const certs = body.cert_chain === undefined ? [] : body.cert_chain;
  if (!Array.isArray(certs)) fail('malformed dstack attestation');
  return {
    platform: 'sev-snp',
    reportData: asBytes(stack.data.report_data, 64),
    report: asBytes(body.report),
    certChain: certs.map((c) => asBytes(c)),
    mrConfig: body.mr_config,
  };
}

/** Decode the hex `dstack_attestation` field (SCALE V0 or MessagePack V1). */
export function decodeDstackAttestation(encoded: unknown): DstackEvidence {
  if (typeof encoded !== 'string' || encoded.length === 0) fail('dstack_attestation must be a non-empty hex string');
  if (encoded.length > MAX_ATTESTATION_HEX) fail('dstack_attestation exceeds size limit');
  if (encoded.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(encoded)) fail('dstack_attestation is not valid hex');
  const data = Buffer.from(encoded, 'hex');
  if (data[0] === 0x00) return decodeScale(data);
  if ((data[0] >= 0x80 && data[0] <= 0x8f) || data[0] === 0xde || data[0] === 0xdf) return decodeMsgPack(data);
  return fail('unknown dstack attestation format');
}

/** Verify SNP dstack evidence, and that the stack and the hardware agree on report_data. */
export async function verifyDstackSnp(evidence: DstackEvidence, options: SnpOptions = {}): Promise<SnpResult> {
  if (evidence.platform !== 'sev-snp' || !evidence.report || evidence.mrConfig === undefined || !evidence.reportData) {
    fail('not SEV-SNP evidence');
  }
  const result = await verifySnpEvidence(evidence.report, evidence.certChain, evidence.mrConfig, options);
  if (!result.reportData.equals(evidence.reportData)) fail('SNP report_data does not match the dstack report_data');
  return result;
}

/** Read a minimum-TCB input: inline JSON or a path to a JSON file. */
export function loadMinTcb(value: string): MinTcb {
  let text = value.trim();
  if (!text.startsWith('{')) text = fs.readFileSync(text, 'utf8');
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
    return parsed;
  } catch {
    return fail('minimum TCB must be a JSON object');
  }
}
