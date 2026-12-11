/**
 * Lookups against a published allowlist file (version 1).
 *
 * The file lists container images, compose files, OS images and a few identifiers that are
 * accepted for a deployment. An entry is accepted when `valid_from <= now` and it has no
 * `revoked_at` (or `now < revoked_at`). Times are RFC 3339 UTC and end in `Z`.
 *
 * This module does no network access, except for the optional https load in `load` and
 * the injectable `fetch` used by `fetchComposeFile`.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import { Buffer } from 'buffer';

export const ACCEPTED = 'accepted';
export const NOT_LISTED = 'not listed';
export const NOT_YET_VALID = 'not yet valid';
export const REVOKED = 'revoked';
export const MISMATCH = 'mismatch';

export type Status = typeof ACCEPTED | typeof NOT_LISTED | typeof NOT_YET_VALID | typeof REVOKED | typeof MISMATCH;

const REQUIRED_MAPS = ['images', 'compose_files', 'os_images', 'keys'];
const IMAGE_REF = /([A-Za-z0-9][A-Za-z0-9._:/-]*)@sha256:([0-9a-fA-F]{64})/g;
const COMMIT = /^[0-9a-f]{40}$/;
const REPO_URL = /^https:\/\/github\.com\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+)$/;
const TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
export const OS_KINDS = ['cloud_api', 'inference'];

/** Bytes returned by a download. */
export type FetchBytes = (url: string) => Promise<Uint8Array>;

export type Entry = Record<string, any>;

export class AllowlistError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AllowlistError';
  }
}

/** Outcome of one lookup. `status` is one of the module constants. */
export class Lookup {
  constructor(
    readonly status: Status,
    readonly what: string,
    readonly entry: Entry | null = null,
    readonly detail: string = '',
  ) {}

  get accepted(): boolean {
    return this.status === ACCEPTED;
  }

  message(): string {
    const text = `${this.what}: ${this.status}`;
    return this.detail ? `${text} (${this.detail})` : text;
  }
}

/** Parse an RFC 3339 UTC time ending in `Z`. */
export function parseTime(value: unknown): Date {
  if (typeof value !== 'string') {
    throw new AllowlistError(`time must be a string, got ${value === null ? 'null' : typeof value}`);
  }
  const m = TIME.exec(value);
  if (m) {
    const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
    const date = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
    if (
      date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d &&
      date.getUTCHours() === h && date.getUTCMinutes() === mi && date.getUTCSeconds() === s
    ) {
      return date;
    }
  }
  throw new AllowlistError(`invalid time ${JSON.stringify(value)}: expected YYYY-MM-DDTHH:MM:SSZ`);
}

/** Return ACCEPTED, NOT_YET_VALID or REVOKED for one entry. */
export function entryStatus(entry: unknown, now: Date = new Date()): Status {
  if (entry === null || typeof entry !== 'object' || Array.isArray(entry) || !('valid_from' in (entry as object))) {
    throw new AllowlistError('entry has no valid_from');
  }
  const e = entry as Entry;
  if (parseTime(e.valid_from).getTime() > now.getTime()) return NOT_YET_VALID;
  if ('revoked_at' in e && !(now.getTime() < parseTime(e.revoked_at).getTime())) return REVOKED;
  return ACCEPTED;
}

export function isAccepted(entry: unknown, now?: Date): boolean {
  return entryStatus(entry, now) === ACCEPTED;
}

/** Lower case, no `docker.io/library/` or `docker.io/` prefix, no tag or digest. */
export function canonicalImageName(ref: string): string {
  let name = ref.trim().toLowerCase().split('@')[0];
  for (const prefix of ['docker.io/library/', 'docker.io/']) {
    if (name.startsWith(prefix)) {
      name = name.slice(prefix.length);
      break;
    }
  }
  const slash = name.lastIndexOf('/');
  const head = name.slice(0, slash + 1);
  let last = name.slice(slash + 1);
  const colon = last.indexOf(':');
  if (colon !== -1) last = last.slice(0, colon);
  return head + last;
}

/**
 * Every `name@sha256:<64 hex>` in a compose or YAML text, as [canonical name, "sha256:..."].
 * Duplicates are removed; order of first appearance is kept.
 */
export function extractImageRefs(text: string): Array<[string, string]> {
  const seen = new Set<string>();
  const found: Array<[string, string]> = [];
  for (const match of text.matchAll(IMAGE_REF)) {
    const item: [string, string] = [canonicalImageName(match[1]), 'sha256:' + match[2].toLowerCase()];
    const key = item.join('\u0000');
    if (!seen.has(key)) {
      seen.add(key);
      found.push(item);
    }
  }
  return found;
}

function own(map: unknown, key: string): Entry | undefined {
  if (map !== null && typeof map === 'object' && Object.prototype.hasOwnProperty.call(map, key)) {
    return (map as Record<string, Entry>)[key];
  }
  return undefined;
}

function stripPrefix(value: string, prefix: string): string {
  return value.startsWith(prefix) ? value.slice(prefix.length) : value;
}

export class Allowlist {
  constructor(readonly data: Record<string, any>, readonly now?: Date) {}

  private judge(what: string, entry: Entry | undefined, now?: Date): Lookup {
    if (entry === undefined) return new Lookup(NOT_LISTED, what);
    const status = entryStatus(entry, now ?? this.now);
    let detail = '';
    if (status === NOT_YET_VALID) detail = `valid from ${entry.valid_from}`;
    else if (status === REVOKED) detail = `revoked at ${entry.revoked_at}`;
    return new Lookup(status, what, entry, detail);
  }

  /** Look up an image. `nameOrRef` may be a full `name[:tag]@sha256:...` reference. */
  image(nameOrRef: string, digest?: string, now?: Date): Lookup {
    if (digest === undefined) {
      if (!nameOrRef.includes('@')) throw new Error('a digest is required');
      digest = nameOrRef.slice(nameOrRef.indexOf('@') + 1);
    }
    digest = digest.toLowerCase();
    if (!digest.startsWith('sha256:')) digest = 'sha256:' + digest;
    const name = canonicalImageName(nameOrRef);
    const entry = own(own(this.data.images, name), digest);
    return this.judge(`image ${name}@${digest}`, entry, now);
  }

  composeFile(fileSha256: string, now?: Date): Lookup {
    const key = stripPrefix(fileSha256.toLowerCase(), 'sha256:');
    return this.judge(`compose file sha256:${key}`, own(this.data.compose_files, key), now);
  }

  osImage(osImageHash: string, now?: Date): Lookup {
    const key = stripPrefix(osImageHash.toLowerCase(), '0x');
    return this.judge(`OS image ${key}`, own(this.data.os_images, key), now);
  }

  /** The OS image must be accepted, of the given kind, and one of its shapes must match all four registers. */
  checkOsImage(
    kind: string,
    osImageHash: string,
    mrtd: string,
    rtmr0: string,
    rtmr1: string,
    rtmr2: string,
    now?: Date,
  ): Lookup {
    const result = this.osImage(osImageHash, now);
    if (!result.accepted) return result;
    const entry = result.entry as Entry;
    if (entry.kind !== kind) {
      return new Lookup(MISMATCH, result.what, entry, `listed as kind ${JSON.stringify(entry.kind)}, expected ${JSON.stringify(kind)}`);
    }
    const wanted = [mrtd, rtmr0, rtmr1, rtmr2].map((v) => stripPrefix(String(v).toLowerCase(), '0x'));
    for (const shape of (entry.shapes ?? []) as Entry[]) {
      const have = ['mrtd', 'rtmr0', 'rtmr1', 'rtmr2'].map((k) => String(shape[k] ?? '').toLowerCase());
      if (have.every((v, i) => v === wanted[i])) return result;
    }
    return new Lookup(MISMATCH, result.what, entry, 'mrtd/rtmr0..2 match none of the listed shapes');
  }

  /** `appId` must equal the listed id for `kind` (`cloud_api` or `inference`). */
  checkAppId(kind: string, appId: string): Lookup {
    const listed = own(this.data.keys?.app_ids ?? {}, kind) as unknown;
    const what = `app_id for ${kind}`;
    if (listed === undefined || listed === null) return new Lookup(NOT_LISTED, what);
    if (stripPrefix(String(appId).toLowerCase(), '0x') !== stripPrefix(String(listed).toLowerCase(), '0x')) {
      return new Lookup(MISMATCH, what, null, 'differs from the listed app_id');
    }
    return new Lookup(ACCEPTED, what);
  }

  /** One lookup per `image@sha256` in `text`. */
  checkImagesInText(text: string, now?: Date): Lookup[] {
    return extractImageRefs(text).map(([name, digest]) => this.image(name, digest, now));
  }
}

export function validateShape(data: unknown): Record<string, any> {
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new AllowlistError('allowlist must be a JSON object');
  }
  const d = data as Record<string, any>;
  if (d.schema_version !== 1) {
    throw new AllowlistError(`unsupported schema_version ${JSON.stringify(d.schema_version)}: expected 1`);
  }
  for (const name of REQUIRED_MAPS) {
    const v = d[name];
    if (v === null || typeof v !== 'object' || Array.isArray(v)) {
      throw new AllowlistError(`allowlist is missing the '${name}' map`);
    }
  }
  return d;
}

/** Load the file from a local path or an https URL. */
export async function load(source: string, now?: Date, get: FetchBytes = httpGet): Promise<Allowlist> {
  let raw: Uint8Array;
  if (source.toLowerCase().startsWith('https://')) {
    try {
      raw = await get(source);
    } catch (e) {
      throw new AllowlistError(`could not download the allowlist: ${e instanceof Error ? e.name : 'Error'}`);
    }
  } else if (source.includes('://')) {
    throw new AllowlistError('allowlist URL must use https');
  } else {
    try {
      raw = fs.readFileSync(source);
    } catch (e) {
      throw new AllowlistError(`could not read the allowlist file: ${(e as NodeJS.ErrnoException).code ?? 'error'}`);
    }
  }
  let data: unknown;
  try {
    data = JSON.parse(Buffer.from(raw).toString('utf-8'));
  } catch {
    throw new AllowlistError('allowlist is not valid JSON');
  }
  return new Allowlist(validateShape(data), now);
}

export async function httpGet(url: string): Promise<Uint8Array> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) throw new Error(`HTTP status ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  } finally {
    clearTimeout(timer);
  }
}

/** https://raw.githubusercontent.com/<owner>/<repo>/<commit>/<path> for a repo URL from an entry. */
export function composeFileUrl(repo: unknown, commit: unknown, path: unknown): string {
  const match = typeof repo === 'string' ? REPO_URL.exec(repo) : null;
  if (!match) throw new AllowlistError('listed repo is not a https://github.com/<owner>/<repo> URL');
  if (typeof commit !== 'string' || !COMMIT.test(commit)) {
    throw new AllowlistError('commit must be 40 lowercase hex characters');
  }
  if (typeof path !== 'string' || !path || path.startsWith('/') || path.split('/').includes('..')) {
    throw new AllowlistError("file path must be relative and must not contain '..'");
  }
  const quoted = path.split('/').map(encodeURIComponent).join('/');
  return `https://raw.githubusercontent.com/${match[1]}/${match[2]}/${commit}/${quoted}`;
}

/** Fetch the YAML named by an action and compare its hash. Returns [bytes or null, result]. */
export async function fetchComposeFile(
  entry: Entry,
  commit: string,
  path: string,
  expectedSha256: string,
  fetchBytes: FetchBytes = httpGet,
): Promise<[Uint8Array | null, Lookup]> {
  const expected = stripPrefix(expectedSha256.toLowerCase(), 'sha256:');
  const what = `compose file download sha256:${expectedSha256}`;
  let url: string;
  try {
    url = composeFileUrl(entry.repo, commit, path);
  } catch (e) {
    return [null, new Lookup(MISMATCH, what, entry, (e as Error).message)];
  }
  let body: Uint8Array;
  try {
    body = await fetchBytes(url);
  } catch (e) {
    return [null, new Lookup(MISMATCH, what, entry, `download failed (${e instanceof Error ? e.name : 'Error'})`)];
  }
  const digest = crypto.createHash('sha256').update(body).digest('hex');
  if (digest !== expected) {
    return [null, new Lookup(MISMATCH, what, entry, 'downloaded bytes hash to a different value')];
  }
  return [body, new Lookup(ACCEPTED, what, entry)];
}
