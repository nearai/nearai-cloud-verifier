#!/usr/bin/env node
/**
 * TypeScript implementation of NEAR AI Cloud TEE Attestation Verifier
 * Straightforward walkthrough for checking a NEAR AI Cloud attestation.
 */

import * as crypto from 'crypto';
import { Buffer } from 'buffer';

import {
  js_verify,
  js_get_collateral,
} from "@phala/dcap-qvl-node";

import {
  DstackEvidence,
  SnpOptions,
  SnpResult,
  SnpVerificationError,
  UnsupportedTeeError,
  decodeDstackAttestation,
  loadMinTcb,
  verifyDstackSnp,
} from './snp_verifier';
import * as golden from './golden';

const API_BASE = process.env.BASE_URL || "https://cloud-api.near.ai";
const API_KEY = process.env.API_KEY || "";
const GPU_VERIFIER_API = "https://nras.attestation.nvidia.com/v3/attest/gpu";
const SIGSTORE_SEARCH_BASE = "https://search.sigstore.dev/?hash=";

interface AttestationBaseInfo {
  // Intel TDX quote (hex). Empty on AMD SEV-SNP reports, which carry dstack_attestation instead.
  intel_quote?: string;
  // dstack Attest output (hex): AMD SEV-SNP evidence, or a TDX quote, in SCALE V0 or MessagePack V1.
  dstack_attestation?: string;
  signing_address: string;
  signing_algo: string;
  // Optional: gateway attestations may omit GPU evidence entirely.
  nvidia_payload?: string;
  tls_cert_fingerprint?: string;
  info: {
    tcb_info: string | {
      app_compose: string;
    };
  };
}

interface AttestationReport extends AttestationBaseInfo {
  model_name?: string;
  model_attestations?: AttestationReport[];
  gateway_attestation?: AttestationReport;
}

interface IntelResult {
  quote: {
    body: {
      reportdata: string;
      mrconfig: string;
    };
    verified: boolean;
    message?: string;
  };
  message?: string;
}

interface NvidiaPayload {
  nonce: string;
}

interface NvidiaResponse {
  x_nvidia_overall_att_result: string;
}

interface ReportDataResult {
  binds_address: boolean;
  embeds_nonce: boolean;
}

interface GpuResult {
  nonce_matches: boolean;
  verdict: string;
}

interface ComposeManagerResult {
  actions_hash_valid: boolean;
}

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalizeJson).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') + '}';
}

function checkComposeManagerActions(report: Record<string, unknown>): ComposeManagerResult | void {
  const cm = report.compose_manager_attestation;
  if (!cm) {
    console.log('\n⚠️  No compose_manager_attestation in report; skipping actions hash check');
    return;
  }

  console.log('\n🔐 Compose-manager actions hash');

  let cmObj: Record<string, unknown>;
  try {
    cmObj = typeof cm === 'string' ? JSON.parse(cm) : cm as Record<string, unknown>;
  } catch (e) {
    console.log('  could not parse compose_manager_attestation:', (e as Error).message);
    return { actions_hash_valid: false };
  }

  const actions = cmObj.actions;
  const actionsHash = cmObj.actions_hash;
  if (actions === undefined || actionsHash === undefined) {
    console.log('  compose_manager_attestation present but missing actions/actions_hash — skipping');
    return;
  }

  const canonical = canonicalizeJson(actions);
  const computed = crypto.createHash('sha256').update(canonical).digest('hex');

  const matches = computed === actionsHash;
  console.log('  actions_hash matches SHA-256(canonicalize(actions)):', matches);
  if (!matches) {
    console.log('    expected:', computed);
    console.log('    actual:  ', actionsHash);
  }

  // Self-consistency check: actions_hash should match report_data[:32] from
  // compose-manager's response. NOT hardware-bound (quote not verified here).
  const cmReportData = cmObj.report_data as string | undefined;
  if (cmReportData) {
    const hex = cmReportData.replace(/^0x/i, '');
    if (/^[0-9a-fA-F]*$/.test(hex) && hex.length >= 64) {
      const reportDataBytes = Buffer.from(hex, 'hex');
      const rdActionsHash = reportDataBytes.subarray(0, 32).toString('hex');
      const bindsReportData = rdActionsHash === actionsHash;
      console.log('  actions_hash matches compose-manager report_data[:32] (unverified quote):', bindsReportData);
      if (!bindsReportData) {
        console.log('    expected:', rdActionsHash);
        console.log('    actual:  ', actionsHash);
      }
    } else {
      console.log('  could not decode compose-manager report_data: invalid hex');
    }
  }

  return { actions_hash_valid: matches };
}

/**
 * Make HTTP request and return JSON response
 */
async function makeRequest(url: string, options: any = {}): Promise<any> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), options.timeout || 30000);

  try {
    const response = await fetch(url, {
      method: options.method || 'GET',
      headers: {
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
      body: options.body ? (typeof options.body === 'string' ? options.body : JSON.stringify(options.body)) : undefined,
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    clearTimeout(timeoutId);
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error('Request timeout');
    }
    throw error;
  }
}

/** Full API response including gateway_attestation, model_attestations, tls_certificate */
export interface AttestationApiReport {
  gateway_attestation?: AttestationReport;
  model_attestations?: AttestationReport[];
  tls_certificate?: string;
  [key: string]: unknown;
}

/**
 * Fetch attestation report from the API.
 * @param model - Model name (query param)
 * @param nonce - Request nonce hex (query param)
 * @param signingAlgo - Signing algorithm, default 'ecdsa'
 * @param includeTls - If true, appends include_tls_fingerprint=true (response includes tls_cert_fingerprint in gateway_attestation and tls_certificate)
 * @param signingAddress - Optional; when set, narrows gateway quote to this signer
 */
async function fetchReport(
  model: string,
  nonce: string,
  signingAlgo: string = 'ecdsa',
  includeTls: boolean = false,
  signingAddress?: string,
): Promise<AttestationApiReport> {
  let url = `${API_BASE}/v1/attestation/report?model=${encodeURIComponent(model)}&nonce=${nonce}&signing_algo=${signingAlgo}`;
  if (includeTls) {
    url += '&include_tls_fingerprint=true';
  }
  if (signingAddress) {
    url += `&signing_address=${encodeURIComponent(signingAddress)}`;
  }
  const headers = API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {};
  return await makeRequest(url, { headers });
}

/**
 * Submit GPU evidence to NVIDIA NRAS for verification
 */
async function fetchNvidiaVerification(payload: NvidiaPayload): Promise<any> {
  const res = await fetch(GPU_VERIFIER_API, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`NRAS ${res.status}: ${text}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/**
 * Decode the payload section of a JWT token
 */
function base64urlDecodeJwtPayload(jwtToken: string): string {
  const payloadB64 = jwtToken.split('.')[1];
  const padded = payloadB64 + '='.repeat((4 - payloadB64.length % 4) % 4);
  return Buffer.from(padded, 'base64url').toString('utf-8');
}

/** report_data from intel quote body (hex string → Buffer) */
function reportDataBufferFromIntel(intelResult: IntelResult): Buffer {
  const hex = intelResult.quote.body.reportdata.replace(/^0x/i, '');
  return Buffer.from(hex, 'hex');
}

/** Signing address as 32-byte buffer (right-padded with zeros), per algo */
function signingAddressPadded32(signingAddress: string, signingAlgo: string): Buffer {
  const algo = signingAlgo.toLowerCase();
  const addrHex = algo === 'ecdsa' ? signingAddress.replace(/^0x/i, '') : signingAddress;
  const signingAddressBytes = Buffer.from(addrHex, 'hex');
  if (signingAddressBytes.length > 32) {
    throw new Error(
      `Signing address is too long: expected at most 32 bytes, got ${signingAddressBytes.length}`,
    );
  }
  return Buffer.concat([signingAddressBytes, Buffer.alloc(32 - signingAddressBytes.length, 0)]);
}

/**
 * Verify that hardware report data (TDX or SEV-SNP) binds the signing address and request nonce.
 *
 * When attestation contains tls_cert_fingerprint (include_tls_fingerprint mode),
 * report_data[0..32] = SHA256(signing_address_bytes || fingerprint_bytes) and
 * report_data[32..64] = raw nonce.
 * Otherwise, report_data[0..32] = padded signing address and
 * report_data[32..64] = raw nonce.
 */
function checkReportData(
  attestation: AttestationReport,
  requestNonce: string,
  intelResult: IntelResult,
): ReportDataResult {
  return checkReportDataBytes(attestation, requestNonce, reportDataBufferFromIntel(intelResult));
}

/** Same check on raw hardware report_data (64 bytes), from either TDX or SEV-SNP. */
function checkReportDataBytes(
  attestation: AttestationReport,
  requestNonce: string,
  reportData: Buffer,
): ReportDataResult {
  const signingAlgo = (attestation.signing_algo || 'ecdsa').toLowerCase();

  const embeddedFirst32 = reportData.subarray(0, 32);
  const embeddedSecond32 = reportData.subarray(32, Math.min(64, reportData.length));

  const tlsCertFingerprint = attestation.tls_cert_fingerprint;
  let bindsAddress: boolean;

  if (tlsCertFingerprint) {
    // TLS binding mode: report_data[0..32] = SHA256(signing_address || fingerprint)
    const addrHex = signingAlgo === 'ecdsa'
      ? attestation.signing_address.replace(/^0x/i, '')
      : attestation.signing_address;
    const signingAddrBytes = Buffer.from(addrHex, 'hex');
    const fpBytes = Buffer.from(tlsCertFingerprint, 'hex');
    const expectedFirst32 = crypto.createHash('sha256').update(signingAddrBytes).update(fpBytes).digest();
    bindsAddress = embeddedFirst32.equals(expectedFirst32);

    console.log('Signing algorithm:', signingAlgo);
    console.log('Report data binds signing address + TLS fingerprint:', bindsAddress);
    if (!bindsAddress) {
      console.log('  expected:', expectedFirst32.toString('hex'));
      console.log('  actual:  ', embeddedFirst32.toString('hex'));
    }
  } else {
    // Standard mode: report_data[0..32] = padded signing address
    const expectedAddress = signingAddressPadded32(attestation.signing_address, signingAlgo);
    bindsAddress = embeddedFirst32.equals(expectedAddress);

    console.log('Signing algorithm:', signingAlgo);
    console.log('Report data binds signing address:', bindsAddress);
    if (!bindsAddress) {
      console.log('  expected:', expectedAddress.toString('hex'), 'actual:', embeddedFirst32.toString('hex'));
    }
  }

  // Nonce is always raw in second 32 bytes
  const rawNonceBytes = Buffer.from(requestNonce, 'hex');
  const embedsNonce = rawNonceBytes.length === 32 && embeddedSecond32.length === 32 && embeddedSecond32.equals(rawNonceBytes);
  console.log('Report data embeds request nonce:', embedsNonce);
  if (!embedsNonce) {
    console.log('  expected:', requestNonce);
    console.log('  actual:  ', embeddedSecond32.toString('hex'));
  }

  return { binds_address: bindsAddress, embeds_nonce: embedsNonce };
}

/**
 * Verify GPU attestation evidence via NVIDIA NRAS
 */
async function checkGpu(attestation: AttestationReport, requestNonce: string): Promise<GpuResult> {
  if (!attestation.nvidia_payload) {
    throw new Error('GPU verification requested but attestation has no nvidia_payload.');
  }
  const payload: NvidiaPayload = JSON.parse(attestation.nvidia_payload);

  // Verify GPU uses the same request_nonce
  const nonceMatches = payload.nonce.toLowerCase() === requestNonce.toLowerCase();
  console.log('GPU payload nonce matches request_nonce:', nonceMatches);

  const body = await fetchNvidiaVerification(payload);
  const jwtToken = body[0][1];
  const verdict = JSON.parse(base64urlDecodeJwtPayload(jwtToken))['x-nvidia-overall-att-result'];
  console.log('NVIDIA attestation verdict:', verdict);

  return {
    nonce_matches: nonceMatches,
    verdict: verdict
  };
}

async function checkTdxQuote(attestation: AttestationBaseInfo): Promise<IntelResult> {
  try {
    const rawQuote = Buffer.from(attestation.intel_quote ?? '', 'hex');
    const now = BigInt(Math.floor(Date.now() / 1000));
    const pccsUrl = "https://api.trustedservices.intel.com/tdx/certification/v4";
    const quoteCollateral = await js_get_collateral(pccsUrl, rawQuote);
    const rawResult: any = js_verify(rawQuote, quoteCollateral, now);

    // Log full raw result similar to Python's to_json()
    try {
      console.log("TDX quote verification result:", JSON.stringify(rawResult, null, 2));
    } catch (_) {
      console.log("TDX quote verification result:", rawResult);
    }

    // Extract report_data and mr_config_id if present (Python parity)
    const td10 = rawResult && rawResult.report && rawResult.report.TD10 ? rawResult.report.TD10 : {};
    const reportData: string = td10.report_data || '';
    const mrConfig: string = td10.mr_config_id || '';

    // TDX status: UpToDate is ideal; OutOfDate still has valid quote crypto—do not fail verification
    const TDX_STATUS_OK = new Set(['UpToDate', 'OutOfDate']);
    const status: string | undefined = typeof rawResult?.status === 'string' ? rawResult.status : undefined;
    const verifiedFromStatus = status ? TDX_STATUS_OK.has(status) : undefined;
    const verified = verifiedFromStatus ?? Boolean(rawResult?.quote?.verified);
    if (status === 'OutOfDate') {
      // Quote still verifies; Intel marks OutOfDate when platform TCB is below
      // current advisory baseline—not a cryptographic failure.
      console.log('Intel TDX quote status: OutOfDate');
    }

    const mapped: IntelResult = {
      quote: {
        body: {
          reportdata: reportData,
          mrconfig: mrConfig,
        },
        verified,
        message: rawResult?.message,
      },
      message: rawResult?.message,
    };

    console.log('Intel TDX quote verified:', mapped.quote.verified);
    if (mapped.message) {
      console.log('Intel TDX verifier message:', mapped.message);
    }

    return mapped;
  } catch (error) {
    console.error("Verification failed:", error);
    throw error;
  }
}

/**
 * Extract all @sha256:xxx image digests and return Sigstore search links
 */
function extractSigstoreLinks(compose: string): string[] {
  if (!compose) {
    return [];
  }

  // Match @sha256:hexdigest pattern in Docker compose
  const pattern = /@sha256:([0-9a-f]{64})/g;
  const digests: string[] = [];
  let match;

  while ((match = pattern.exec(compose)) !== null) {
    digests.push(match[1]);
  }

  // Deduplicate digests while preserving order
  const seen = new Set<string>();
  const uniqueDigests: string[] = [];
  for (const digest of digests) {
    if (!seen.has(digest)) {
      seen.add(digest);
      uniqueDigests.push(digest);
    }
  }

  return uniqueDigests.map(digest => `${SIGSTORE_SEARCH_BASE}sha256:${digest}`);
}

/**
 * Check that Sigstore links are accessible (not 404)
 */
async function checkSigstoreLinks(links: string[]): Promise<Array<[string, boolean, number | string]>> {
  const results: Array<[string, boolean, number | string]> = [];
  
  for (const link of links) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 10000);
      const response = await fetch(link, { method: 'HEAD', redirect: 'follow', signal: controller.signal });
      clearTimeout(timeoutId);
      const accessible = response.status < 400;
      results.push([link, accessible, response.status]);
    } catch (error) {
      results.push([link, false, error instanceof Error ? error.message : String(error)]);
    }
  }
  
  return results;
}

/** Parsed tcb_info object with optional app_compose string (shared by Sigstore + compose display). */
function parsedTcbInfo(attestation: AttestationBaseInfo): Record<string, unknown> | null {
  const raw = attestation.info?.tcb_info;
  if (raw == null) return null;
  return typeof raw === 'string' ? (JSON.parse(raw) as Record<string, unknown>) : (raw as Record<string, unknown>);
}

async function showSigstoreProvenance(attestation: AttestationBaseInfo): Promise<void> {
  const tcbInfo = parsedTcbInfo(attestation);
  if (!tcbInfo) return;
  const compose = tcbInfo.app_compose as string | undefined;
  if (!compose) {
    return;
  }

  const sigstoreLinks = extractSigstoreLinks(compose);
  if (sigstoreLinks.length === 0) {
    return;
  }

  console.log('\n🔐 Sigstore provenance');
  console.log('Checking Sigstore accessibility for container images...');
  const linkResults = await checkSigstoreLinks(sigstoreLinks);

  for (const [link, accessible, status] of linkResults) {
    if (accessible) {
      console.log(`  ✓ ${link} (HTTP ${status})`);
    } else {
      console.log(`  ✗ ${link} (HTTP ${status})`);
    }
  }
}

/**
 * Display the Docker compose manifest and verify against mr_config from verified quote
 */
function showCompose(attestation: AttestationBaseInfo, intelResult: IntelResult): void {
  const tcbInfo = parsedTcbInfo(attestation);
  if (!tcbInfo) return;
  const appCompose = tcbInfo.app_compose as string | undefined;
  if (!appCompose) {
    return;
  }
  
  const dockerCompose = JSON.parse(appCompose).docker_compose_file;
  
  console.log('\nDocker compose manifest attested by the enclave:');
  console.log(dockerCompose);

  const composeHash = crypto.createHash('sha256').update(appCompose).digest('hex');
  console.log('Compose sha256:', composeHash);

  const mrConfig = intelResult.quote.body.mrconfig;
  console.log('mr_config (from verified quote):', mrConfig);
  const expectedMrConfig = '01' + composeHash;
  console.log('mr_config matches compose hash:', mrConfig.toLowerCase().startsWith(expectedMrConfig.toLowerCase()));
}

/** Print one line per lookup; return the messages of those that were not accepted. */
function printLookups(lookups: golden.Lookup[]): string[] {
  const failures: string[] = [];
  for (const lookup of lookups) {
    if (lookup.accepted) {
      console.log(`  ✓ ${lookup.message()}`);
    } else {
      console.log(`  ✗ ${lookup.message()}`);
      failures.push(lookup.message());
    }
  }
  return failures;
}

/** Every image@sha256 in the attested boot app_compose must be an accepted allowlist entry. */
function checkAllowlistImages(allowlist: golden.Allowlist, attestation: AttestationBaseInfo): string[] {
  console.log('\n🔐 Allowlist: images in the attested app_compose');
  let composeText: string | undefined;
  try {
    const appCompose = parsedTcbInfo(attestation)?.app_compose as string | undefined;
    composeText = appCompose ? JSON.parse(appCompose).docker_compose_file : undefined;
  } catch {
    composeText = undefined;
  }
  if (typeof composeText !== 'string' || !composeText) {
    return printLookups([new golden.Lookup(golden.NOT_LISTED, 'attested app_compose', null, 'missing or unreadable')]);
  }
  const refs = golden.extractImageRefs(composeText);
  if (refs.length === 0) {
    return printLookups([new golden.Lookup(golden.NOT_LISTED, 'images in app_compose', null, 'none found')]);
  }
  return printLookups(refs.map(([name, digest]) => allowlist.image(name, digest)));
}

function actionsOf(cm: unknown): Array<Record<string, any>> {
  const parsed = typeof cm === 'string' ? JSON.parse(cm) : cm;
  const actions = parsed !== null && typeof parsed === 'object' ? (parsed as Record<string, any>).actions : undefined;
  return (Array.isArray(actions) ? actions : []).filter((a) => a !== null && typeof a === 'object' && !Array.isArray(a));
}

/**
 * Actions of the compose files that are deployed: per file, its last compose_up/compose_down,
 * kept if it is a compose_up.
 *
 * A compose_up without a file name cannot be grouped and is returned as it is, so that it is reported.
 */
function deployedFiles(cm: unknown): Array<Record<string, any>> {
  const last = new Map<unknown, Record<string, any>>();
  for (const action of actionsOf(cm)) {
    const name = action.action;
    const hasFile = typeof action.file === 'string';
    if (name === 'compose_up' && !hasFile) {
      last.set(action, action);
    } else if ((name === 'compose_up' || name === 'compose_down') && hasFile) {
      last.delete(action.file);
      last.set(action.file, action);
    }
  }
  return [...last.values()].filter((a) => a.action === 'compose_up');
}

/** The image of the last compose_manager_started action must be an accepted allowlist entry. */
function checkAllowlistManagerImage(allowlist: golden.Allowlist, cm: unknown): string[] {
  let started: Array<Record<string, any>>;
  try {
    started = cm ? actionsOf(cm).filter((a) => a.action === 'compose_manager_started') : [];
  } catch {
    started = [];
  }
  if (started.length === 0) return [];
  console.log('\n🔐 Allowlist: compose-manager image');
  const image = started[started.length - 1].image;
  if (typeof image !== 'string' || !image.includes('@sha256:')) {
    return printLookups([new golden.Lookup(golden.NOT_LISTED, 'compose-manager image', null, 'no image@sha256 reported')]);
  }
  return printLookups([allowlist.image(image)]);
}

/** Check every deployed compose file: listed hash, matching download, listed images in it. */
async function checkAllowlistComposeUp(
  allowlist: golden.Allowlist,
  cm: unknown,
  fetchBytes?: golden.FetchBytes,
  required: boolean = true,
): Promise<string[]> {
  console.log('\n🔐 Allowlist: deployed compose files');
  let actions: Array<Record<string, any>>;
  try {
    actions = cm ? deployedFiles(cm) : [];
  } catch {
    actions = [];
  }
  if (actions.length === 0) {
    if (!required) {
      console.log('  no deployed compose file; nothing to check');
      return [];
    }
    return printLookups([new golden.Lookup(golden.NOT_LISTED, 'deployed compose file', null, 'none reported')]);
  }
  const failures: string[] = [];
  for (const action of actions) {
    const { file: path, commit, file_sha256: fileHash } = action;
    console.log(`  compose file ${typeof path === 'string' ? path : '(no file name)'}`);
    if (!(typeof path === 'string' && typeof commit === 'string' && typeof fileHash === 'string')) {
      failures.push(...printLookups([
        new golden.Lookup(golden.MISMATCH, 'compose_up action', null, 'file, commit or file_sha256 missing; cannot be verified'),
      ]));
      continue;
    }
    const listed = allowlist.composeFile(fileHash);
    failures.push(...printLookups([listed]));
    if (!listed.accepted) continue;
    const [body, download] = await golden.fetchComposeFile(listed.entry as golden.Entry, commit, path, fileHash, fetchBytes);
    failures.push(...printLookups([download]));
    if (body === null) continue;
    const refs = golden.extractImageRefs(Buffer.from(body).toString('utf-8'));
    if (refs.length === 0) {
      failures.push(...printLookups([new golden.Lookup(golden.NOT_LISTED, 'images in compose file', null, 'none found')]));
    } else {
      failures.push(...printLookups(refs.map(([name, digest]) => allowlist.image(name, digest))));
    }
  }
  return failures;
}

/** Checks of the compose-manager attestation: its own image, then every deployed compose file. */
async function checkAllowlistActions(
  allowlist: golden.Allowlist,
  cm: unknown,
  fetchBytes?: golden.FetchBytes,
  required: boolean = true,
): Promise<string[]> {
  return [
    ...checkAllowlistManagerImage(allowlist, cm),
    ...(await checkAllowlistComposeUp(allowlist, cm, fetchBytes, required)),
  ];
}

/**
 * Hook, not called yet: the report fields parsed today do not expose these values.
 * Call it with the OS image hash and the boot registers once they are read from a verified report.
 */
function checkAllowlistOsImage(
  allowlist: golden.Allowlist,
  kind: string,
  osImageHash: string,
  mrtd: string,
  rtmr0: string,
  rtmr1: string,
  rtmr2: string,
): string[] {
  console.log('\n🔐 Allowlist: OS image');
  return printLookups([allowlist.checkOsImage(kind, osImageHash, mrtd, rtmr0, rtmr1, rtmr2)]);
}

/** Hook, not called yet: the app id is not read from the report today. */
function checkAllowlistAppId(allowlist: golden.Allowlist, kind: string, appId: string): string[] {
  console.log('\n🔐 Allowlist: app id');
  return printLookups([allowlist.checkAppId(kind, appId)]);
}

type CpuTee =
  | { tee: 'tdx'; intelQuote: string }
  | { tee: 'sev-snp'; evidence: DstackEvidence };

/**
 * Decide which CPU TEE a report carries. Fails closed on anything unrecognised.
 *
 * A present dstack_attestation is authoritative: if it is invalid the report fails, it does
 * not fall back to intel_quote.
 */
function selectCpuTee(attestation: AttestationBaseInfo): CpuTee {
  if (Object.prototype.hasOwnProperty.call(attestation, 'dstack_attestation')) {
    const evidence = decodeDstackAttestation(attestation.dstack_attestation);
    if (evidence.platform === 'sev-snp') return { tee: 'sev-snp', evidence };
    if (evidence.platform === 'tdx' && evidence.quote) return { tee: 'tdx', intelQuote: evidence.quote.toString('hex') };
    throw new UnsupportedTeeError(`unsupported TEE platform '${evidence.platform}'`);
  }
  if (attestation.intel_quote) return { tee: 'tdx', intelQuote: attestation.intel_quote };
  throw new UnsupportedTeeError('report carries no CPU TEE evidence (no dstack_attestation or intel_quote)');
}

/** Show the compose file and check it against the compose hash in the signed mr_config. */
function showSnpCompose(attestation: AttestationBaseInfo, snpResult: SnpResult): { compose_matches: boolean | null } {
  console.log('\nSEV-SNP launch configuration (HOST_DATA binds this document):');
  console.log('  key provider:', snpResult.keyProvider);
  console.log('  compose_hash (from verified report):', snpResult.composeHash);
  const tcbInfo = parsedTcbInfo(attestation);
  const appCompose = tcbInfo?.app_compose as string | undefined;
  if (!appCompose) {
    console.log('  no app_compose in report; compose hash not compared');
    return { compose_matches: null };
  }
  console.log('\nDocker compose manifest attested by the enclave:');
  console.log(JSON.parse(appCompose).docker_compose_file);
  const composeHash = crypto.createHash('sha256').update(appCompose).digest('hex');
  console.log('Compose sha256:', composeHash);
  const matches = composeHash === snpResult.composeHash;
  console.log('compose hash matches verified report:', matches);
  if (!matches) {
    throw new SnpVerificationError('app_compose does not match the compose hash in the verified report');
  }
  return { compose_matches: true };
}

interface CpuTeeResult {
  tee: 'tdx' | 'sev-snp';
  intelResult?: IntelResult;
  snpResult?: SnpResult;
}

/**
 * Verify the CPU TEE evidence and its report_data binding.
 *
 * Intel TDX reports keep the existing checks. AMD SEV-SNP reports are verified in full and
 * throw SnpVerificationError on any failure.
 */
async function checkCpuTee(
  attestation: AttestationReport,
  requestNonce: string,
  snpOptions?: SnpOptions,
): Promise<CpuTeeResult> {
  const selected = selectCpuTee(attestation);
  if (selected.tee === 'tdx') {
    console.log('\n🔐 Intel TDX quote');
    const intelResult = await checkTdxQuote({ ...attestation, intel_quote: selected.intelQuote });
    console.log('\n🔐 TDX report data');
    checkReportData(attestation, requestNonce, intelResult);
    return { tee: 'tdx', intelResult };
  }

  console.log('\n🔐 AMD SEV-SNP report');
  const snpResult = await verifyDstackSnp(selected.evidence, snpOptions);
  console.log('Product:', snpResult.product);
  console.log('Launch measurement:', snpResult.measurement);
  console.log('Chip id:', snpResult.chipId);
  console.log('Reported TCB:', JSON.stringify(snpResult.reportedTcb));
  if (snpResult.tcbFloorEnforced) {
    console.log('TCB meets the configured minimum: true');
  } else {
    console.log('TCB minimum: not enforced (pass --snp-min-tcb to set one)');
  }
  if (snpResult.measurementAllowed === null) {
    console.log('Launch measurement: not compared (pass --snp-allowed-measurement to pin it)');
  } else {
    console.log('Launch measurement is approved:', snpResult.measurementAllowed);
  }
  console.log('SEV-SNP report verified: true');

  console.log('\n🔐 SEV-SNP report data');
  const binding = checkReportDataBytes(attestation, requestNonce, snpResult.reportData);
  if (!(binding.binds_address && binding.embeds_nonce)) {
    throw new SnpVerificationError('report_data does not bind the signing address and request nonce');
  }
  return { tee: 'sev-snp', snpResult };
}

/**
 * Verify a single attestation.
 *
 * When attestation contains tls_cert_fingerprint (from include_tls_fingerprint),
 * report_data[0..32] = SHA256(signing_address || fingerprint) is verified automatically.
 *
 * With an allowlist, also checks the attested images (and, for model attestations, the
 * deployed compose files). Returns the messages of the failed allowlist checks.
 */
async function verifyAttestation(
  attestation: AttestationReport,
  requestNonce: string,
  verifyModel: boolean,
  snpOptions?: SnpOptions,
  allowlist?: golden.Allowlist,
  fetchBytes?: golden.FetchBytes,
): Promise<string[]> {
  console.log('🔐 Attestation');

  console.log('Request nonce:', requestNonce);
  if (attestation.signing_address) {
    console.log('\nSigning address:', attestation.signing_address);
  }

  const cpu = await checkCpuTee(attestation, requestNonce, snpOptions);

  if (verifyModel) {
    console.log('\n🔐 GPU attestation');
    await checkGpu(attestation, requestNonce);
  }

  if (cpu.tee === 'tdx') {
    showCompose(attestation, cpu.intelResult!);
  } else {
    showSnpCompose(attestation, cpu.snpResult!);
  }
  await showSigstoreProvenance(attestation);
  checkComposeManagerActions(attestation as unknown as Record<string, unknown>);

  const failures: string[] = [];
  if (allowlist) {
    failures.push(...checkAllowlistImages(allowlist, attestation));
    if (verifyModel) {
      failures.push(
        ...(await checkAllowlistActions(allowlist, (attestation as any).compose_manager_attestation, fetchBytes)),
      );
    }
  }
  return failures;
}

/**
 * Gateway-only verification with TLS fingerprint binding.
 * Call from chat_verifier when --verify-tls; all logic lives here.
 */
async function verifyGatewayTlsBinding(
  signingAddress: string,
  model: string,
  signingAlgo: string = 'ecdsa',
  snpOptions?: SnpOptions,
): Promise<void> {
  const requestNonce = crypto.randomBytes(32).toString('hex');
  const report = await fetchReport(model, requestNonce, signingAlgo, true, signingAddress);
  const gateway = report.gateway_attestation;

  if (!gateway) {
    console.log('No gateway_attestation in report (cannot verify TLS binding).');
    return;
  }
  if (!gateway.tls_cert_fingerprint) {
    console.log(
      'TLS verification requested but gateway has no tls_cert_fingerprint ' +
        '(configure the gateway to include a TLS certificate fingerprint in attestation, or omit --verify-tls).',
    );
    return;
  }

  console.log('========================================');
  console.log('🔐 Gateway attestation (include_tls_fingerprint)');
  console.log('========================================');
  await verifyAttestation(gateway, requestNonce, false, snpOptions);
}

/** Value following `flag` in argv, or undefined. */
function argValue(args: string[], flag: string): string | undefined {
  const i = args.indexOf(flag);
  return i !== -1 && args[i + 1] ? args[i + 1] : undefined;
}

/** All values of a repeatable flag. */
function argValues(args: string[], flag: string): string[] {
  const values: string[] = [];
  args.forEach((arg, i) => {
    if (arg === flag && args[i + 1]) values.push(args[i + 1]);
  });
  return values;
}

/** Build SEV-SNP inputs from CLI values, falling back to SNP_MIN_TCB and SNP_ALLOWED_MEASUREMENTS. */
function snpOptionsFromArgs(args: string[]): SnpOptions {
  const minTcb = argValue(args, '--snp-min-tcb') ?? process.env.SNP_MIN_TCB;
  let allowed = argValues(args, '--snp-allowed-measurement');
  if (allowed.length === 0 && process.env.SNP_ALLOWED_MEASUREMENTS) {
    allowed = process.env.SNP_ALLOWED_MEASUREMENTS.split(',').map((m) => m.trim()).filter(Boolean);
  }
  return {
    minTcb: minTcb ? loadMinTcb(minTcb) : null,
    allowedMeasurements: allowed.length > 0 ? allowed : null,
  };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const allowlistSource = argValue(args, '--allowlist') ?? process.env.ALLOWLIST;
  const allowlist = allowlistSource ? await golden.load(allowlistSource) : undefined;
  const failures: string[] = [];
  const modelIndex = args.indexOf('--model');
  const model = modelIndex !== -1 && args[modelIndex + 1] ? args[modelIndex + 1] : 'deepseek-ai/DeepSeek-V3.1';
  const includeTls = args.includes('--verify-tls');
  const snpOptions = snpOptionsFromArgs(args);

  const requestNonce = crypto.randomBytes(32).toString('hex');
  const report = await fetchReport(model, requestNonce, 'ecdsa', includeTls);

  if (!report.gateway_attestation) {
    console.log('No gateway attestation found');
    return;
  }

  console.log('========================================');
  console.log('🔐 Gateway attestation');
  console.log('========================================');
  failures.push(...await verifyAttestation(
    report.gateway_attestation,
    requestNonce,
    false,
    snpOptions,
    allowlist,
  ));

  // Verify model attestations
  if (!report.model_attestations) {
    console.log('No model attestations found');
    finishAllowlist(failures);
    return;
  }

  let idx = 0;
  for (const modelAttestation of report.model_attestations) {
    idx += 1;
    console.log('\n\n\n========================================');
    console.log(`🔐 Model attestations: (#${idx})`);
    console.log('========================================');
    failures.push(...await verifyAttestation(modelAttestation, requestNonce, true, snpOptions, allowlist));
  }

  // Top-level compose-manager attestation (present on model proxy responses)
  checkComposeManagerActions(report as unknown as Record<string, unknown>);
  if (allowlist && report.compose_manager_attestation) {
    failures.push(...await checkAllowlistActions(allowlist, report.compose_manager_attestation, undefined, false));
  }
  finishAllowlist(failures);
}

/** A failed allowlist check fails the run. */
function finishAllowlist(failures: string[]): void {
  if (failures.length > 0) {
    throw new golden.AllowlistError(`${failures.length} allowlist check(s) failed`);
  }
}

// Run the main function if this file is executed directly
if (require.main === module) {
  main().catch((error) => {
    if (error instanceof SnpVerificationError || error instanceof UnsupportedTeeError || error instanceof golden.AllowlistError) {
      console.error(`\nVERIFICATION FAILED: ${error.message}`);
    } else {
      console.error(error);
    }
    process.exitCode = 1;
  });
}

export {
  fetchReport,
  verifyGatewayTlsBinding,
  checkTdxQuote,
  checkReportData,
  checkReportDataBytes,
  checkCpuTee,
  selectCpuTee,
  showSnpCompose,
  snpOptionsFromArgs,
  checkGpu,
  verifyAttestation,
  showSigstoreProvenance,
  showCompose,
  checkComposeManagerActions,
  checkAllowlistImages,
  checkAllowlistManagerImage,
  checkAllowlistComposeUp,
  checkAllowlistActions,
  checkAllowlistOsImage,
  checkAllowlistAppId,
  deployedFiles,
  canonicalizeJson,
  AttestationBaseInfo,
  AttestationReport,
  IntelResult,
  ReportDataResult,
  GpuResult,
  ComposeManagerResult,
};
