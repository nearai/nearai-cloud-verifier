/**
 * Tests for the SEV-SNP path of model_verifier.
 *
 * Evidence is SYNTHETIC (fixtures/snp/synthetic.json, throwaway roots injected through SnpOptions).
 * No network access: AMD collateral comes from the injected fetch and NVIDIA's service is a local
 * stub reached through the global fetch override.
 */
import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';

import {
  AttestationReport,
  checkCpuTee,
  selectCpuTee,
  snpOptionsFromArgs,
  verifyAttestation,
} from './model_verifier';
import * as snp from './snp_verifier';

const data = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'snp', 'synthetic.json'), 'utf8'));
const ctx = data.context;

function options(extra: snp.SnpOptions = {}): snp.SnpOptions {
  const p = data.products.milan;
  return {
    fetch: async (url) => (url.endsWith('/crl') ? Buffer.from(p.crl_der, 'hex') : Buffer.alloc(0)),
    now: ctx.now,
    anchors: { milan: snp.anchorFromPem('milan', p.ask_pem, p.ark_pem) },
    ...extra,
  };
}

function attestation(variant = 'valid', extra: Record<string, unknown> = {}): AttestationReport {
  return {
    signing_address: ctx.signing_address,
    signing_algo: ctx.signing_algo,
    intel_quote: '',
    dstack_attestation: data.variants[variant].scale,
    info: { tcb_info: { app_compose: ctx.app_compose } },
    ...extra,
  } as unknown as AttestationReport;
}

async function quietly<T>(fn: () => Promise<T>): Promise<{ result: T; output: string }> {
  const original = console.log;
  const lines: string[] = [];
  console.log = (...args: unknown[]) => void lines.push(args.map(String).join(' '));
  try {
    return { result: await fn(), output: lines.join('\n') };
  } finally {
    console.log = original;
  }
}

const verify = (att: AttestationReport, nonce: string = ctx.nonce, extra: snp.SnpOptions = {}) =>
  quietly(() => verifyAttestation(att, nonce, false, options(extra)));

async function rejects(promise: Promise<unknown>, pattern: RegExp, type: new (...a: never[]) => Error = snp.SnpVerificationError) {
  await assert.rejects(promise, (error: Error) => {
    assert.ok(error instanceof type, `unexpected error type: ${error}`);
    assert.match(error.message, pattern);
    return true;
  });
}

// ------------------------------------------------------------------- TEE selection

test('dstack SNP evidence selects the SEV-SNP path', () => {
  assert.equal(selectCpuTee(attestation()).tee, 'sev-snp');
});

test('intel_quote alone is TDX, and TDX inside dstack_attestation uses its quote', () => {
  assert.deepEqual(selectCpuTee({ intel_quote: 'abcd' } as unknown as AttestationReport), { tee: 'tdx', intelQuote: 'abcd' });
  for (const encoding of ['scale', 'msgpack']) {
    const att = { dstack_attestation: data.tdx_in_dstack[encoding], intel_quote: '' } as unknown as AttestationReport;
    assert.deepEqual(selectCpuTee(att), { tee: 'tdx', intelQuote: data.tdx_in_dstack.quote_hex });
  }
});

test('a report with no CPU TEE evidence fails closed', () => {
  for (const att of [{}, { intel_quote: '' }, { intel_quote: null }, { nvidia_payload: '{}' }]) {
    assert.throws(() => selectCpuTee(att as unknown as AttestationReport), snp.UnsupportedTeeError);
  }
});

test('a present but invalid dstack_attestation does not fall back to intel_quote', () => {
  for (const bad of ['', 'not hex', '0009', '00', null, 5]) {
    const att = { dstack_attestation: bad, intel_quote: 'abcd' } as unknown as AttestationReport;
    assert.throws(() => selectCpuTee(att), (e: Error) => e instanceof snp.SnpVerificationError || e instanceof snp.UnsupportedTeeError, String(bad));
  }
});

test('an unknown platform fails closed', () => {
  const scale = Buffer.from(data.variants.valid.scale, 'hex');
  const att = { dstack_attestation: Buffer.concat([Buffer.from([0, 1]), scale.subarray(2)]).toString('hex'), intel_quote: 'abcd' };
  assert.throws(() => selectCpuTee(att as unknown as AttestationReport), snp.UnsupportedTeeError);
});

// ---------------------------------------------------------------- verifyAttestation

test('a valid report binds the signing address and nonce', async () => {
  const { output } = await verify(attestation());
  assert.match(output, /SEV-SNP report verified: true/);
  assert.match(output, /Report data binds signing address: true/);
  assert.match(output, /Report data embeds request nonce: true/);
  assert.match(output, /compose hash matches verified report: true/);
  assert.match(output, /TCB minimum: not enforced/);
});

test('the TLS fingerprint binding is the same as on TDX', async () => {
  const att = attestation('tls_binding', { tls_cert_fingerprint: ctx.tls_cert_fingerprint });
  const { output } = await verify(att);
  assert.match(output, /binds signing address \+ TLS fingerprint: true/);
  // The same report without the fingerprint binds a different first half.
  await rejects(verify(attestation('tls_binding')), /report_data/);
});

test('a wrong nonce or signer fails', async () => {
  await rejects(verify(attestation(), '33'.repeat(32)), /report_data/);
  await rejects(verify(attestation('wrong_nonce')), /report_data/);
  await rejects(verify(attestation('wrong_signing_address')), /report_data/);
  await rejects(verify(attestation('valid', { signing_address: '0x' + '99'.repeat(20) })), /report_data/);
});

test('the compose file must match the verified report', async () => {
  const other = { tcb_info: { app_compose: JSON.stringify({ docker_compose_file: 'other' }) } };
  await rejects(verify(attestation('valid', { info: other })), /app_compose/);
  await rejects(verify(attestation('compose_hash_mismatch')), /app_compose/);
  // tcb_info as a JSON string is accepted like on the TDX path.
  const asString = { tcb_info: JSON.stringify({ app_compose: ctx.app_compose }) };
  const { output } = await verify(attestation('valid', { info: asString }));
  assert.match(output, /matches verified report: true/);
});

test('rejected evidence raises', async () => {
  for (const name of ['debug_enabled', 'bad_host_data', 'tampered_report', 'stack_report_data_mismatch']) {
    await rejects(verify(attestation(name)), /./);
  }
});

test('minimum TCB and measurement inputs are applied', async () => {
  const floor = { milan: { bootloader: 4, tee: 0, snp: 23, microcode: 209 } };
  await rejects(verify(attestation(), ctx.nonce, { minTcb: floor }), /below/);
  await rejects(verify(attestation(), ctx.nonce, { allowedMeasurements: ['00'.repeat(48)] }), /approved list/);
  const { output } = await verify(attestation(), ctx.nonce, { allowedMeasurements: [ctx.measurement] });
  assert.match(output, /Launch measurement is approved: true/);
});

test('a report without CPU evidence fails closed in verifyAttestation', async () => {
  const att = attestation();
  delete (att as { dstack_attestation?: string }).dstack_attestation;
  await rejects(verify(att), /no CPU TEE evidence/, snp.UnsupportedTeeError);
});

test('GPU evidence is checked exactly as before', async () => {
  const payload = { nonce: ctx.nonce, evidence_list: [{ arch: 'BLACKWELL' }], arch: 'BLACKWELL' };
  const att = attestation('valid', { nvidia_payload: JSON.stringify(payload) });
  const claims = Buffer.from(JSON.stringify({ 'x-nvidia-overall-att-result': true })).toString('base64url');
  const originalFetch = globalThis.fetch;
  const sent: unknown[] = [];
  globalThis.fetch = (async (url: string, init?: { body?: string }) => {
    assert.match(String(url), /nras\.attestation\.nvidia\.com/);
    sent.push(JSON.parse(init?.body ?? 'null'));
    return new Response(JSON.stringify([['JWT', `h.${claims}.s`]]), { status: 200 });
  }) as typeof fetch;
  try {
    const { output } = await quietly(() => verifyAttestation(att, ctx.nonce, true, options()));
    assert.deepEqual(sent, [payload]);
    assert.match(output, /GPU payload nonce matches request_nonce: true/);
    assert.match(output, /NVIDIA attestation verdict: true/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('checkCpuTee reports the SNP result', async () => {
  const { result } = await quietly(() => checkCpuTee(attestation(), ctx.nonce, options()));
  assert.equal(result.tee, 'sev-snp');
  assert.equal(result.snpResult?.product, 'milan');
});

// ---------------------------------------------------------------------- CLI inputs

test('SEV-SNP inputs come from flags or the environment', () => {
  const saved = { t: process.env.SNP_MIN_TCB, m: process.env.SNP_ALLOWED_MEASUREMENTS };
  try {
    delete process.env.SNP_MIN_TCB;
    delete process.env.SNP_ALLOWED_MEASUREMENTS;
    assert.deepEqual(snpOptionsFromArgs([]), { minTcb: null, allowedMeasurements: null });
    const flags = ['--snp-min-tcb', '{"milan":{"snp":2}}', '--snp-allowed-measurement', 'aa', '--snp-allowed-measurement', 'bb'];
    assert.deepEqual(snpOptionsFromArgs(flags), { minTcb: { milan: { snp: 2 } }, allowedMeasurements: ['aa', 'bb'] });
    process.env.SNP_MIN_TCB = '{"milan":{"snp":1}}';
    process.env.SNP_ALLOWED_MEASUREMENTS = 'cc, dd';
    assert.deepEqual(snpOptionsFromArgs([]), { minTcb: { milan: { snp: 1 } }, allowedMeasurements: ['cc', 'dd'] });
  } finally {
    for (const [key, value] of [['SNP_MIN_TCB', saved.t], ['SNP_ALLOWED_MEASUREMENTS', saved.m]] as const) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test('chat_verifier enforces SNP options during checkAttestation', async () => {
  const { checkAttestation } = await import('./chat_verifier');
  const floor = { milan: { bootloader: 4, tee: 0, snp: 23, microcode: 209 } };
  await rejects(
    quietly(() => checkAttestation(ctx.signing_address, attestation(), ctx.nonce, options({ minTcb: floor }))),
    /below/,
    snp.SnpVerificationError,
  );
  const saved = { t: process.env.SNP_MIN_TCB, m: process.env.SNP_ALLOWED_MEASUREMENTS };
  try {
    process.env.SNP_MIN_TCB = '{not json';
    delete process.env.SNP_ALLOWED_MEASUREMENTS;
    await rejects(
      quietly(() => checkAttestation(ctx.signing_address, attestation(), ctx.nonce)),
      /JSON/i,
      snp.SnpVerificationError,
    );
  } finally {
    for (const [key, value] of [['SNP_MIN_TCB', saved.t], ['SNP_ALLOWED_MEASUREMENTS', saved.m]] as const) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});
