/**
 * CapKernel cryptographic handles + anti-smuggling primitives.
 *
 * Handle format: `@cap:<id>.<sig>`
 *   id  = 8 lowercase hex chars
 *   sig = first 16 lowercase hex chars (8 bytes) of
 *         HMAC-SHA256(sessionKey, `${id}:${label}:${sha256(rawBytes)}`)
 *
 * The session key is 32 ephemeral random bytes, never logged, never serialized,
 * never sent to any LLM.
 */
import crypto from 'node:crypto';
import { inspect } from 'node:util';
import type { Label } from '../policy/lattice.js';
import { joinLabels } from '../policy/lattice.js';

/** Scanner used on EVERY string in tool-call arguments (spec §2). */
export const HANDLE_SCAN_RE = /@cap:[A-Za-z0-9._-]*/g;
/** Strict shape every scanned match must satisfy. */
export const HANDLE_STRICT_RE = /^@cap:([0-9a-f]{8})\.([0-9a-f]{16})$/;
/** Case-insensitive marker detector (catches `@CAP:` / `@Cap:` evasion attempts). */
const HANDLE_MARKER_ANYCASE_RE = /@cap:/gi;
/** Ingest defang target. */
export const DEFANGED_MARKER = '@cap\u200b:';

export const SESSION_KEY_BYTES = 32;
export const SIG_HEX_CHARS = 16;
export const SIG_BYTES = 8;
export const MAX_ARG_DEPTH = 64;

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Ingest sanitizer: defang every literal `@cap:` (any case) so untrusted bytes can
 * never smuggle a second-order handle through the Vault.
 */
export function defang(s: string): string {
  return s.replace(/@cap:/gi, DEFANGED_MARKER);
}

/** True if the string contains any `@cap:` marker in any letter case. */
export function hasHandleMarker(s: string): boolean {
  HANDLE_MARKER_ANYCASE_RE.lastIndex = 0;
  return HANDLE_MARKER_ANYCASE_RE.test(s);
}

export function parseHandle(s: string): { id: string; sig: string } | null {
  if (typeof s !== 'string') return null;
  const m = HANDLE_STRICT_RE.exec(s);
  if (!m) return null;
  return { id: m[1]!, sig: m[2]! };
}

/**
 * Constant-time compare of two hex signatures. Performs an explicit byte-length
 * check BEFORE `crypto.timingSafeEqual`, so mismatched lengths return false and
 * never throw `RangeError`.
 */
export function safeSigEqual(expectedHex: string, givenHex: string): boolean {
  if (typeof expectedHex !== 'string' || typeof givenHex !== 'string') return false;
  if (!/^[0-9a-f]*$/.test(givenHex) || givenHex.length % 2 !== 0) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const given = Buffer.from(givenHex, 'hex');
  if (expected.length !== SIG_BYTES) return false;
  if (given.length !== expected.length) return false;
  return crypto.timingSafeEqual(expected, given);
}

/**
 * Holds the per-session HMAC key. The key is a private class field: it is not
 * enumerable, not JSON-serializable and hidden from `util.inspect`.
 */
export class HandleAuthority {
  readonly #key: Buffer;

  constructor(key?: Buffer) {
    const k = key ?? crypto.randomBytes(SESSION_KEY_BYTES);
    if (!Buffer.isBuffer(k) || k.length !== SESSION_KEY_BYTES) {
      throw new Error('CAP_KEY_INVALID: session key must be exactly 32 bytes');
    }
    this.#key = Buffer.from(k);
  }

  /** Returns the 16-hex-char signature for (id, label, raw). */
  sign(id: string, label: Label, raw: string): string {
    const msg = `${id}:${label}:${sha256Hex(Buffer.from(raw, 'utf8'))}`;
    return crypto.createHmac('sha256', this.#key).update(msg, 'utf8').digest('hex').slice(0, SIG_HEX_CHARS);
  }

  mint(id: string, label: Label, raw: string): string {
    if (!/^[0-9a-f]{8}$/.test(id)) throw new Error('CAP_INTERNAL: bad handle id');
    return `@cap:${id}.${this.sign(id, label, raw)}`;
  }

  verify(id: string, label: Label, raw: string, sigHex: string): boolean {
    return safeSigEqual(this.sign(id, label, raw), sigHex);
  }

  toJSON(): string {
    return '[HandleAuthority]';
  }

  [inspect.custom](): string {
    return '[HandleAuthority]';
  }
}

/** A handle that has been fully verified (shape + vault presence + HMAC). */
export interface ResolvedHandle {
  id: string;
  label: Label;
  raw: string;
  sourceTool: string;
  callId: string;
}

export interface HandleResolver {
  /** Strict resolve: returns null unless shape, vault presence and HMAC all check out. */
  resolve(handle: string): ResolvedHandle | null;
}

export type GuardFailure = {
  ok: false;
  code: 'CAP_INVALID_HANDLE' | 'CAP_BAD_REQUEST';
  param: string | null;
  reason: string;
};

export interface ParamFlow {
  param: string;
  label: Label;
  refs: ResolvedHandle[];
  /** All string leaves of this param (pre-dereference), for literal checks. */
  strings: string[];
}

export type GuardSuccess = {
  ok: true;
  params: Map<string, ParamFlow>;
};

const MAX_ARG_NODES = 10_000;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * Recursive JSON AST argument guard (spec §2):
 *   1. Scan every string (and every object key) for `/@cap:[A-Za-z0-9._-]*\/g`.
 *   2. Every match must be a strict handle that exists in the Vault and passes
 *      the 8-byte constant-time HMAC compare. Any failure -> CAP_INVALID_HANDLE.
 *      Any `@cap:` marker in a non-lowercase spelling is also rejected.
 *   3. Each top-level param's effective label = join(TRUSTED, ...referenced labels).
 *
 * Operates on the already-parsed JS value: never on raw wire JSON bytes.
 */
export function guardArguments(args: unknown, resolver: HandleResolver): GuardSuccess | GuardFailure {
  if (!isPlainObject(args)) {
    return { ok: false, code: 'CAP_BAD_REQUEST', param: null, reason: 'arguments must be a JSON object' };
  }
  const params = new Map<string, ParamFlow>();
  const state = { nodes: 0, active: new WeakSet<object>() };
  state.active.add(args);
  for (const param of Object.keys(args)) {
    if (hasHandleMarker(param)) {
      return { ok: false, code: 'CAP_INVALID_HANDLE', param: null, reason: 'handle in argument key' };
    }
    const flow: ParamFlow = { param, label: 'TRUSTED', refs: [], strings: [] };
    const failure = walkParam(args[param], param, flow, resolver, 1, state);
    if (failure) return failure;
    flow.label = joinLabels('TRUSTED', ...flow.refs.map((r) => r.label));
    params.set(param, flow);
  }
  return { ok: true, params };
}

function walkParam(
  value: unknown,
  param: string,
  flow: ParamFlow,
  resolver: HandleResolver,
  depth: number,
  state: { nodes: number; active: WeakSet<object> },
): GuardFailure | null {
  if (depth > MAX_ARG_DEPTH) {
    return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'arguments nested too deeply' };
  }
  if (++state.nodes > MAX_ARG_NODES) {
    return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'arguments exceed node limit' };
  }
  if (typeof value === 'string') {
    flow.strings.push(value);
    return scanString(value, param, flow, resolver);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'non-finite number in arguments' };
    }
    flow.strings.push(String(value));
    return null;
  }
  if (typeof value === 'boolean' || value === null || value === undefined) {
    return null;
  }
  if (Array.isArray(value)) {
    if (state.active.has(value)) {
      return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'cyclic arguments rejected' };
    }
    state.active.add(value);
    for (const item of value) {
      const f = walkParam(item, param, flow, resolver, depth + 1, state);
      if (f) {
        state.active.delete(value);
        return f;
      }
    }
    state.active.delete(value);
    return null;
  }
  if (isPlainObject(value)) {
    if (state.active.has(value)) {
      return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'cyclic arguments rejected' };
    }
    state.active.add(value);
    for (const key of Object.keys(value)) {
      if (hasHandleMarker(key)) {
        state.active.delete(value);
        return { ok: false, code: 'CAP_INVALID_HANDLE', param, reason: 'handle in object key' };
      }
      flow.strings.push(key);
      const f = walkParam(value[key], param, flow, resolver, depth + 1, state);
      if (f) {
        state.active.delete(value);
        return f;
      }
    }
    state.active.delete(value);
    return null;
  }
  return { ok: false, code: 'CAP_BAD_REQUEST', param, reason: 'unsupported value type in arguments' };
}

function scanString(s: string, param: string, flow: ParamFlow, resolver: HandleResolver): GuardFailure | null {
  // Count lowercase strict-scanner matches vs. any-case markers: a mismatch means
  // an `@CAP:`-style evasion attempt -> fail closed.
  const anyCase = s.match(HANDLE_MARKER_ANYCASE_RE)?.length ?? 0;
  const matches = s.match(HANDLE_SCAN_RE) ?? [];
  if (anyCase !== matches.length) {
    return { ok: false, code: 'CAP_INVALID_HANDLE', param, reason: 'non-canonical handle marker' };
  }
  for (const m of matches) {
    if (!HANDLE_STRICT_RE.test(m)) {
      return { ok: false, code: 'CAP_INVALID_HANDLE', param, reason: 'malformed handle' };
    }
    const resolved = resolver.resolve(m);
    if (!resolved) {
      return { ok: false, code: 'CAP_INVALID_HANDLE', param, reason: 'unknown or forged handle' };
    }
    flow.refs.push(resolved);
  }
  return null;
}

/**
 * Level-0 dereference: single-pass `.replace()` over one parsed in-memory JS
 * string. Never applied to raw wire JSON and never recursive (replacement text
 * is not re-scanned; vault text is also defanged at ingest).
 */
export function dereferenceString(s: string, resolver: HandleResolver): string {
  return s.replace(HANDLE_SCAN_RE, (m) => {
    const r = resolver.resolve(m);
    if (!r) throw new Error('CAP_INTERNAL: dereference of unverified handle');
    return r.raw;
  });
}

/** Deep-clones a parsed JSON value, dereferencing handles in every string leaf. */
export function dereferenceValue(value: unknown, resolver: HandleResolver, depth = 0): unknown {
  if (depth > MAX_ARG_DEPTH) throw new Error('CAP_INTERNAL: depth');
  if (typeof value === 'string') return dereferenceString(value, resolver);
  if (Array.isArray(value)) return value.map((v) => dereferenceValue(v, resolver, depth + 1));
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      // defineProperty: a literal "__proto__" key stays an own data property.
      Object.defineProperty(out, key, {
        value: dereferenceValue(value[key], resolver, depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

/** Extracts the 8-hex id of every strict handle in a string (no verification). */
export function handleIdsIn(s: string): string[] {
  const ids: string[] = [];
  for (const m of s.match(HANDLE_SCAN_RE) ?? []) {
    const p = parseHandle(m);
    if (p) ids.push(p.id);
  }
  return ids;
}
