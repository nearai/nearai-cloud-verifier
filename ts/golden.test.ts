/**
 * Offline tests for golden.ts and the allowlist checks in model_verifier.
 * All values are made up. Run: pnpm test
 */
import * as assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';

import * as golden from './golden';
import * as mv from './model_verifier';

const NOW = new Date('2030-01-01T12:00:00Z');
const D1 = 'sha256:' + '11'.repeat(32);
const D2 = 'sha256:' + '22'.repeat(32);
const D3 = 'sha256:' + '33'.repeat(32);
const REPO = 'https://github.com/example-org/example-repo';
const COMMIT = 'ab'.repeat(20);
const YAML = `services:\n  a:\n    image: docker.io/Example/App:v1@${D1}\n  b:\n    image: "other/tool@${D2}"\n`;
const sha = (text: string) => crypto.createHash('sha256').update(text).digest('hex');
const YAML_HASH = sha(YAML);
const OS_HASH = 'cd'.repeat(32);
const MR = { mrtd: 'a1'.repeat(48), rtmr0: 'a2'.repeat(48), rtmr1: 'a3'.repeat(48), rtmr2: 'a4'.repeat(48) };
const PAST = '2029-01-01T00:00:00Z';
const FUTURE = '2031-01-01T00:00:00Z';

const imageEntry = (extra: Record<string, unknown> = {}) => ({ upstream: true, valid_from: PAST, ...extra });

function data(): Record<string, any> {
  return {
    schema_version: 1,
    images: {
      'example/app': { [D1]: imageEntry() },
      'other/tool': { [D2]: imageEntry() },
      'later/img': { [D1]: imageEntry({ valid_from: FUTURE }) },
      'gone/img': { [D1]: imageEntry({ revoked_at: '2029-06-01T00:00:00Z' }) },
    },
    compose_files: { [YAML_HASH]: { repo: REPO, commit: COMMIT, path: 'dir/stack.yaml', valid_from: PAST } },
    os_images: {
      [OS_HASH]: {
        id: 'os:test', kind: 'inference', archive: 'https://example.com/os.tar', computed_with: 'tool',
        shapes: [{ vm_config: {}, ...MR }], valid_from: PAST,
      },
    },
    keys: { kms_root_k256: '00', accepted_mr_kms: [], app_ids: { cloud_api: 'aa'.repeat(20), inference: 'bb'.repeat(20) } },
  };
}

const allowlist = (d: Record<string, any> = data()) => new golden.Allowlist(d, NOW);
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

async function quiet<T>(fn: () => T | Promise<T>): Promise<{ result: T; out: string }> {
  const original = console.log;
  const lines: string[] = [];
  console.log = (...args: unknown[]) => void lines.push(args.map(String).join(' '));
  try {
    return { result: await fn(), out: lines.join('\n') };
  } finally {
    console.log = original;
  }
}

/** A fetch stub that records the urls it was asked for. */
function stub(body: string | ((url: string) => string)) {
  const urls: string[] = [];
  const fn: golden.FetchBytes = async (url) => {
    urls.push(url);
    return Buffer.from(typeof body === 'function' ? body(url) : body);
  };
  return { fn, urls };
}

// ------------------------------------------------------------------ names and times

test('image names are canonicalized', () => {
  const cases: Record<string, string> = {
    'docker.io/nearaidev/vllm:v1@sha256:abc': 'nearaidev/vllm',
    'docker.io/library/Ubuntu:22.04': 'ubuntu',
    'NearAIDev/App': 'nearaidev/app',
    'docker.io/nearaidev/app': 'nearaidev/app',
    'registry.example.com:5000/team/app:1.0': 'registry.example.com:5000/team/app',
    'registry.example.com:5000/team/app': 'registry.example.com:5000/team/app',
    'nginx@sha256:abc': 'nginx',
  };
  for (const [ref, want] of Object.entries(cases)) assert.equal(golden.canonicalImageName(ref), want, ref);
});

test('acceptance rule and its boundaries', () => {
  assert.ok(golden.isAccepted({ valid_from: iso(NOW) }, NOW)); // equality
  assert.ok(!golden.isAccepted({ valid_from: iso(new Date(NOW.getTime() + 1000)) }, NOW));
  assert.equal(golden.entryStatus({ valid_from: FUTURE }, NOW), golden.NOT_YET_VALID);
  assert.equal(golden.entryStatus({ valid_from: PAST, revoked_at: iso(NOW) }, NOW), golden.REVOKED); // equality revokes
  assert.equal(
    golden.entryStatus({ valid_from: PAST, revoked_at: iso(new Date(NOW.getTime() + 1000)) }, NOW),
    golden.ACCEPTED,
  );
});

test('bad times and entries are errors', () => {
  for (const bad of ['2030-01-01', '2030-01-01T00:00:00+00:00', '2030-02-31T00:00:00Z', 5]) {
    assert.throws(() => golden.parseTime(bad), golden.AllowlistError);
  }
  assert.throws(() => golden.entryStatus({}, NOW), golden.AllowlistError);
});

// ---------------------------------------------------------------------- extraction

test('image references are extracted', () => {
  assert.deepEqual(golden.extractImageRefs(YAML), [['example/app', D1], ['other/tool', D2]]);
});

test('duplicates are removed and references without a digest are ignored', () => {
  const text = `image: a/b@${D1}\nimage: a/b:v2@${D1}\nimage: a/c:latest\nimage: a/d@sha256:short`;
  assert.deepEqual(golden.extractImageRefs(text), [['a/b', D1]]);
});

// ------------------------------------------------------------------------- lookups

test('image lookups return each status', () => {
  const al = allowlist();
  assert.equal(al.image('docker.io/Example/App:v1', D1).status, golden.ACCEPTED);
  assert.equal(al.image(`example/app:v1@${D1}`).status, golden.ACCEPTED);
  assert.equal(al.image('example/app', D3).status, golden.NOT_LISTED);
  assert.equal(al.image('unknown/img', D1).status, golden.NOT_LISTED);
  assert.equal(al.image('constructor', D1).status, golden.NOT_LISTED);
  const later = al.image('later/img', D1);
  assert.equal(later.status, golden.NOT_YET_VALID);
  assert.ok(later.message().includes(FUTURE));
  assert.equal(al.image('gone/img', D1).status, golden.REVOKED);
});

test('compose file and OS image lookups', () => {
  const al = allowlist();
  assert.ok(al.composeFile(YAML_HASH).accepted);
  assert.equal(al.composeFile('00'.repeat(32)).status, golden.NOT_LISTED);
  assert.ok(al.osImage(OS_HASH).accepted);
  assert.equal(al.osImage('00'.repeat(32)).status, golden.NOT_LISTED);
});

test('OS image registers and kind', () => {
  const al = allowlist();
  const args = [OS_HASH, MR.mrtd, MR.rtmr0, MR.rtmr1, MR.rtmr2] as const;
  assert.ok(al.checkOsImage('inference', ...args).accepted);
  assert.equal(al.checkOsImage('cloud_api', ...args).status, golden.MISMATCH);
  assert.equal(al.checkOsImage('inference', OS_HASH, MR.mrtd, MR.rtmr0, MR.rtmr1, 'ff'.repeat(48)).status, golden.MISMATCH);
});

test('app id', () => {
  const al = allowlist();
  assert.ok(al.checkAppId('inference', '0x' + 'BB'.repeat(20)).accepted);
  assert.equal(al.checkAppId('cloud_api', 'bb'.repeat(20)).status, golden.MISMATCH);
  assert.equal(al.checkAppId('other', 'bb'.repeat(20)).status, golden.NOT_LISTED);
});

// -------------------------------------------------------------------------- loading

function writeTemp(content: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'golden-test-'));
  const file = path.join(dir, 'list.json');
  fs.writeFileSync(file, content);
  return file;
}

test('load from a path and from an https URL', async () => {
  const file = writeTemp(JSON.stringify(data()));
  try {
    assert.ok((await golden.load(file, NOW)).composeFile(YAML_HASH).accepted);
  } finally {
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
  }
  const urls: string[] = [];
  const get: golden.FetchBytes = async (url) => {
    urls.push(url);
    return Buffer.from(JSON.stringify(data()));
  };
  assert.ok((await golden.load('https://example.com/list.json', NOW, get)).osImage(OS_HASH).accepted);
  assert.deepEqual(urls, ['https://example.com/list.json']);
});

test('load rejects bad files and non-https URLs', async () => {
  const missing: Record<string, any> = data();
  delete missing.os_images;
  for (const content of ['not json', '[]', JSON.stringify({ ...data(), schema_version: 2 }), JSON.stringify(missing)]) {
    const file = writeTemp(content);
    try {
      await assert.rejects(golden.load(file), golden.AllowlistError);
    } finally {
      fs.rmSync(path.dirname(file), { recursive: true, force: true });
    }
  }
  await assert.rejects(golden.load('/nonexistent/list.json'), golden.AllowlistError);
  await assert.rejects(golden.load('ftp://example.com/list.json'), golden.AllowlistError);
  const failing: golden.FetchBytes = async () => {
    throw new Error('boom');
  };
  await assert.rejects(golden.load('https://example.com/list.json', NOW, failing), /could not download/);
});

// ------------------------------------------------------------------ gateway compose

const tcb = (composeText: string) => ({
  info: { tcb_info: { app_compose: JSON.stringify({ docker_compose_file: composeText }) } },
}) as unknown as mv.AttestationBaseInfo;

test('gateway compose: all images listed', async () => {
  const { result, out } = await quiet(() => mv.checkAllowlistImages(allowlist(), tcb(YAML)));
  assert.deepEqual(result, []);
  assert.ok(out.includes(`✓ image example/app@${D1}: accepted`));
});

test('gateway compose: unlisted and revoked images fail', async () => {
  const text = YAML + `  c:\n    image: new/img@${D3}\n  d:\n    image: gone/img@${D1}\n`;
  const { result, out } = await quiet(() => mv.checkAllowlistImages(allowlist(), tcb(text)));
  assert.equal(result.length, 2);
  assert.ok(result[0].includes('not listed'));
  assert.ok(result[1].includes('revoked'));
  assert.ok(out.includes('✗'));
});

test('gateway compose: a missing compose fails', async () => {
  const { result } = await quiet(() => mv.checkAllowlistImages(allowlist(), { info: {} } as unknown as mv.AttestationBaseInfo));
  assert.equal(result.length, 1);
});

// -------------------------------------------------------------------------- compose up

type Action = Record<string, unknown>;
const upAction = (extra: Action = {}): Action => ({
  action: 'compose_up', file: 'dir/stack.yaml', commit: COMMIT, file_sha256: YAML_HASH, ...extra,
});
const cm = (extra: Action = {}) => ({ actions: [{ action: 'compose_down' }, upAction(extra)] });

const runComposeUp = (value: unknown, fetchFn?: golden.FetchBytes, d?: Record<string, any>, required = true) =>
  quiet(() => mv.checkAllowlistComposeUp(allowlist(d), value, fetchFn, required));

test('compose up: ok, and the download url', async () => {
  const s = stub(YAML);
  const { result } = await runComposeUp(cm(), s.fn);
  assert.deepEqual(result, []);
  assert.deepEqual(s.urls, [`https://raw.githubusercontent.com/example-org/example-repo/${COMMIT}/dir/stack.yaml`]);
});

test('compose up: the JSON string form is accepted', async () => {
  const { result } = await runComposeUp(JSON.stringify(cm()), stub(YAML).fn);
  assert.deepEqual(result, []);
});

test('compose up: a downloaded file with another hash fails', async () => {
  const { result } = await runComposeUp(cm(), stub(YAML + '# edited\n').fn);
  assert.equal(result.length, 1);
  assert.ok(result[0].includes('different value'));
});

test('compose up: a file hash that is not listed is not fetched', async () => {
  const s = stub(YAML);
  const { result } = await runComposeUp(cm({ file_sha256: '00'.repeat(32) }), s.fn);
  assert.equal(result.length, 1);
  assert.ok(result[0].includes('not listed'));
  assert.equal(s.urls.length, 0);
});

test('compose up: an unlisted image inside the compose file fails', async () => {
  const text = YAML + `  c:\n    image: new/img@${D3}\n`;
  const d = data();
  d.compose_files = { [sha(text)]: d.compose_files[YAML_HASH] };
  const { result } = await runComposeUp(cm({ file_sha256: sha(text) }), stub(text).fn, d);
  assert.equal(result.length, 1);
  assert.ok(result[0].includes('new/img'));
});

test('compose up: older actions for the same file are ignored', async () => {
  const old = upAction({ file_sha256: '00'.repeat(32) });
  const { result } = await runComposeUp({ actions: [old, upAction()] }, stub(YAML).fn);
  assert.deepEqual(result, []);
});

test('compose up: two files are both checked', async () => {
  const other = `services:\n  c:\n    image: other/tool@${D2}\n`;
  const d = data();
  d.compose_files[sha(other)] = d.compose_files[YAML_HASH];
  const value = { actions: [upAction(), upAction({ file: 'dir/two.yaml', file_sha256: sha(other) })] };
  const s = stub((url) => (url.endsWith('two.yaml') ? other : YAML));
  const { result, out } = await runComposeUp(value, s.fn, d);
  assert.deepEqual(result, []);
  assert.equal(s.urls.length, 2);
  assert.ok(out.includes('compose file dir/stack.yaml'));
  assert.ok(out.includes('compose file dir/two.yaml'));
});

test('compose up: a file brought down is not checked', async () => {
  const s = stub(YAML);
  const value = { actions: [upAction(), { action: 'compose_down', file: 'dir/stack.yaml' }] };
  const required = await runComposeUp(value, s.fn);
  assert.equal(s.urls.length, 0);
  assert.equal(required.result.length, 1); // nothing deployed, and the check is required
  assert.deepEqual((await runComposeUp(value, s.fn, undefined, false)).result, []);
});

test('compose up: bringing one file down leaves the other checked', async () => {
  const two = upAction({ file: 'dir/two.yaml', file_sha256: '00'.repeat(32) });
  const value = { actions: [two, upAction(), { action: 'compose_down', file: 'dir/two.yaml' }] };
  assert.deepEqual((await runComposeUp(value, stub(YAML).fn)).result, []);
});

test('compose up: a re-up with a newer hash checks only the newest', async () => {
  const newText = YAML + '# v2\n';
  const d = data();
  d.compose_files[sha(newText)] = d.compose_files[YAML_HASH];
  delete d.compose_files[YAML_HASH]; // the older hash is no longer listed: must not matter
  const value = {
    actions: [upAction(), { action: 'compose_down', file: 'dir/stack.yaml' }, upAction({ file_sha256: sha(newText) })],
  };
  const s = stub(newText);
  const { result } = await runComposeUp(value, s.fn, d);
  assert.deepEqual(result, []);
  assert.equal(s.urls.length, 1);
});

test('compose up: a missing hash or commit is a failure', async () => {
  for (const missing of ['file_sha256', 'commit']) {
    const action = { ...upAction() };
    delete action[missing];
    const s = stub(YAML);
    const { result } = await runComposeUp({ actions: [action] }, s.fn);
    assert.equal(result.length, 1, missing);
    assert.ok(result[0].includes('cannot be verified'));
    assert.equal(s.urls.length, 0);
  }
});

test('compose up: a missing file name is a failure', async () => {
  const action = { action: 'compose_up', commit: COMMIT, file_sha256: YAML_HASH };
  assert.equal((await runComposeUp({ actions: [action] })).result.length, 1);
});

test('compose up: no action', async () => {
  assert.equal((await runComposeUp({ actions: [] })).result.length, 1);
  assert.deepEqual((await runComposeUp(null, undefined, undefined, false)).result, []);
});

test('compose up: a bad path is not fetched', async () => {
  const s = stub(YAML);
  const { result } = await runComposeUp(cm({ file: '../x.yaml' }), s.fn);
  assert.equal(result.length, 1);
  assert.equal(s.urls.length, 0);
});

test('compose up: a failing download is a failure', async () => {
  const failing: golden.FetchBytes = async () => {
    throw new Error('boom');
  };
  const { result } = await runComposeUp(cm(), failing);
  assert.equal(result.length, 1);
  assert.ok(result[0].includes('download failed'));
});

// ---------------------------------------------------------------------- manager image

const manager = (actions: Action[]) => quiet(() => mv.checkAllowlistManagerImage(allowlist(), { actions }));

test('manager image: the last started action decides', async () => {
  const old = { action: 'compose_manager_started', image: `unknown/mgr@${D3}` };
  const latest = { action: 'compose_manager_started', image: `docker.io/Other/Tool:v2@${D2}` };
  const { result, out } = await manager([old, { action: 'compose_down', file: 'x' }, latest]);
  assert.deepEqual(result, []);
  assert.ok(out.includes('compose-manager image'));
});

test('manager image: not listed', async () => {
  const { result } = await manager([{ action: 'compose_manager_started', image: `unknown/mgr@${D3}` }]);
  assert.equal(result.length, 1);
  assert.ok(result[0].includes('not listed'));
});

test('manager image: no image reported, and no started action', async () => {
  assert.equal((await manager([{ action: 'compose_manager_started' }])).result.length, 1);
  assert.deepEqual((await manager([{ action: 'compose_down', file: 'x' }])).result, []);
});

// ------------------------------------------------------------------------------ hooks

test('the OS image and app id hooks print and return', async () => {
  const os1 = await quiet(() => mv.checkAllowlistOsImage(allowlist(), 'inference', OS_HASH, MR.mrtd, MR.rtmr0, MR.rtmr1, MR.rtmr2));
  assert.deepEqual(os1.result, []);
  assert.ok(os1.out.includes('Allowlist: OS image'));
  assert.equal((await quiet(() => mv.checkAllowlistAppId(allowlist(), 'inference', '00'.repeat(20)))).result.length, 1);
});

// ----------------------------------------------------------------------------- wiring

test('verifyAttestation: unchanged without an allowlist, checked with one', async () => {
  const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'snp', 'synthetic.json'), 'utf8'));
  const ctx = fixture.context;
  const p = fixture.products.milan;
  const snp = await import('./snp_verifier');
  const options = {
    fetch: async (url: string) => (url.endsWith('/crl') ? Buffer.from(p.crl_der, 'hex') : Buffer.alloc(0)),
    now: ctx.now,
    anchors: { milan: snp.anchorFromPem('milan', p.ask_pem, p.ark_pem) },
  };
  const att = {
    signing_address: ctx.signing_address,
    signing_algo: ctx.signing_algo,
    intel_quote: '',
    dstack_attestation: fixture.variants.valid.scale,
    info: { tcb_info: { app_compose: ctx.app_compose } },
  } as unknown as mv.AttestationReport;

  const plain = await quiet(() => mv.verifyAttestation(att, ctx.nonce, false, options));
  assert.deepEqual(plain.result, []);
  assert.ok(!plain.out.includes('Allowlist'));

  // The synthetic compose names no image, so the check reports that and fails.
  const checked = await quiet(() => mv.verifyAttestation(att, ctx.nonce, false, options, allowlist()));
  assert.equal(checked.result.length, 1);
  assert.ok(checked.out.includes('Allowlist: images'));
  assert.ok(!checked.out.includes('Allowlist: deployed compose files'));
});
