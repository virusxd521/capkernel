/**
 * Per-session Capability Vault + derivedLiterals provenance tracker.
 *
 * Holds the raw bytes behind every `@cap:` handle. Raw bytes never leave the
 * kernel except via (a) Level-0 opaque pass-through into an allowed sink param,
 * (b) TRUSTED_DERIVED dereference into an allowed param, or (c) the final-turn
 * user-facing `renderDisplay` copy.
 */
import crypto from 'node:crypto';
import { inspect } from 'node:util';
import { HandleAuthority, defang, parseHandle, type HandleResolver, type ResolvedHandle } from '../crypto/handles.js';
import type { Label } from '../policy/lattice.js';

export const DERIVED_LITERAL_MIN_LENGTH = 4;
export const MAX_VAULT_ENTRY_BYTES = 4 * 1024 * 1024;
const MAX_DECODE_PASSES = 8;

export interface Provenance {
  sourceTool: string;
  callId: string;
  parents?: string[];
  schema?: string;
}

interface VaultEntry {
  readonly id: string;
  readonly label: Label;
  readonly raw: string;
  readonly sig: string;
  readonly sourceTool: string;
  readonly callId: string;
  readonly parents: readonly string[];
  readonly schema?: string;
  readonly createdAt: number;
}

export interface VaultEntryMeta {
  id: string;
  label: Label;
  sourceTool: string;
  callId: string;
  parents: readonly string[];
  schema?: string;
}

export interface DerivedLiteralSource {
  kind: 'cap_extract' | 'unsealed_structural';
  handleId?: string;
  sourceTool: string;
}

interface IndexedDerivedLiteral {
  source: DerivedLiteralSource;
  normLower: string;
  normAlnum: string;
  b64Needles: string[];
  hexNeedles: string[];
}

const CONFUSABLE_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0445': 'x', '\u0443': 'y', '\u0456': 'i', '\u043a': 'k', '\u043c': 'm',
  '\u0442': 't', '\u043d': 'h', '\u0410': 'a', '\u0415': 'e', '\u041e': 'o',
  '\u0420': 'p', '\u0421': 'c', '\u0425': 'x', '\u0423': 'y', '\u0406': 'i',
  '\u041a': 'k', '\u041c': 'm', '\u0422': 't', '\u041d': 'h',
};

function normalizeForMatch(s: string): string {
  const nfkc = s.normalize('NFKC').replace(/\p{Cf}/gu, '');
  let folded = '';
  for (const ch of nfkc) {
    folded += CONFUSABLE_MAP[ch] ?? ch;
  }
  return folded.toLowerCase();
}

function alnum(s: string): string {
  return normalizeForMatch(s).replace(/[^a-z0-9]/g, '');
}

/** Tolerant single-pass percent decoder: decodes valid `%XX` UTF-8 runs without aborting on `%ZZ` or trailing `%`. */
function decodePercentOnce(s: string): string {
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      const bytes = run
        .slice(1)
        .split('%')
        .map((hex) => parseInt(hex, 16));
      return Buffer.from(bytes).toString('utf8');
    }
  });
}

function decodeVariants(s: string): string[] {
  const out = new Set<string>([s]);
  const seeds = [s];
  if (s.includes('+')) seeds.push(s.replace(/\+/g, ' '));
  for (const seed of seeds) {
    let cur = seed;
    out.add(cur);
    for (let pass = 0; pass < MAX_DECODE_PASSES; pass++) {
      const next = decodePercentOnce(cur);
      if (next === cur) break;
      out.add(next);
      if (next.includes('+')) out.add(next.replace(/\+/g, ' '));
      cur = next;
    }
  }
  return [...out];
}

function b64NeedlesFor(raw: string): string[] {
  const needles = new Set<string>();
  const forms = new Set([raw, raw.toLowerCase(), raw.toUpperCase()]);
  for (const f of forms) {
    const std = Buffer.from(f, 'utf8').toString('base64').replace(/=+$/, '');
    const url = Buffer.from(f, 'utf8').toString('base64url');
    if (std.length >= 4) needles.add(std.toLowerCase());
    if (url.length >= 4) needles.add(url.toLowerCase());
    // Offset-1 and offset-2 invariant interior slices (bytes after first byte & before final trailing bleed)
    if (f.length >= 6) {
      for (const pad of ['x', 'xx']) {
        const shifted = Buffer.from(pad + f, 'utf8').toString('base64').replace(/=+$/, '');
        const inner = shifted.slice(2, -2);
        if (inner.length >= 5) needles.add(inner.toLowerCase());
        const shiftedUrl = Buffer.from(pad + f, 'utf8').toString('base64url');
        const innerUrl = shiftedUrl.slice(2, -2);
        if (innerUrl.length >= 5) needles.add(innerUrl.toLowerCase());
      }
    }
  }
  return [...needles];
}

function hexNeedlesFor(raw: string): string[] {
  const needles = new Set<string>();
  for (const f of new Set([raw, raw.toLowerCase(), raw.toUpperCase()])) {
    const h = Buffer.from(f, 'utf8').toString('hex').toLowerCase();
    if (h.length >= 8) needles.add(h);
  }
  return [...needles];
}

function extractDecodedB64Text(hay: string): string[] {
  const out: string[] = [];
  const compact = hay.replace(/[\s\p{Cf}]+/gu, '');
  for (const m of compact.matchAll(/[A-Za-z0-9+/=_-]{8,512}/g)) {
    const token = m[0];
    try {
      const normalized = token.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const decoded = Buffer.from(padded, 'base64').toString('utf8');
      if (decoded.length >= DERIVED_LITERAL_MIN_LENGTH) out.push(decoded);
    } catch {
      // ignore non-base64 runs
    }
  }
  return out;
}

export class CapabilityVault implements HandleResolver {
  readonly #authority: HandleAuthority;
  readonly #entries = new Map<string, VaultEntry>();
  /** Lowercased normalized derived literals -> indexed matcher + provenance. */
  readonly #derived = new Map<string, IndexedDerivedLiteral>();

  constructor(authority: HandleAuthority) {
    this.#authority = authority;
  }

  get size(): number {
    return this.#entries.size;
  }

  /**
   * Seals raw bytes under a fresh handle. Ingest sanitizer: raw text is defanged
   * (`@cap:` -> `@cap\u200b:`) BEFORE storage and before the HMAC is computed.
   */
  seal(raw: string, label: Label, prov: Provenance): string {
    const asStr = typeof raw === 'string' ? raw : typeof raw === 'number' || typeof raw === 'boolean' ? String(raw) : '';
    if (Buffer.byteLength(asStr, 'utf8') > MAX_VAULT_ENTRY_BYTES) {
      throw new Error('CAP_VAULT_ENTRY_TOO_LARGE');
    }
    const wellFormed = (asStr as string & { toWellFormed?: () => string }).toWellFormed?.() ?? asStr;
    const clean = defang(wellFormed);
    if (Buffer.byteLength(clean, 'utf8') > MAX_VAULT_ENTRY_BYTES) {
      throw new Error('CAP_VAULT_ENTRY_TOO_LARGE');
    }
    let id: string;
    do {
      id = crypto.randomBytes(4).toString('hex');
    } while (this.#entries.has(id));
    const handle = this.#authority.mint(id, label, clean);
    const sig = handle.slice(handle.indexOf('.') + 1);
    this.#entries.set(id, {
      id,
      label,
      raw: clean,
      sig,
      sourceTool: prov.sourceTool,
      callId: prov.callId,
      parents: Object.freeze([...(prov.parents ?? [])]),
      ...(prov.schema ? { schema: prov.schema } : {}),
      createdAt: Date.now(),
    });
    return handle;
  }

  /** Strict resolve: shape + vault presence + recomputed HMAC (constant-time). */
  resolve(handle: string): ResolvedHandle | null {
    const parsed = parseHandle(handle);
    if (!parsed) return null;
    const entry = this.#entries.get(parsed.id);
    if (!entry) return null;
    if (!this.#authority.verify(entry.id, entry.label, entry.raw, parsed.sig)) return null;
    return { id: entry.id, label: entry.label, raw: entry.raw, sourceTool: entry.sourceTool, callId: entry.callId };
  }

  /** Metadata only (never raw bytes): safe for zero-echo provenance. */
  meta(id: string): VaultEntryMeta | undefined {
    const e = this.#entries.get(id);
    if (!e) return undefined;
    return { id: e.id, label: e.label, sourceTool: e.sourceTool, callId: e.callId, parents: e.parents, ...(e.schema ? { schema: e.schema } : {}) };
  }

  // ---------------------------------------------------------------- derived literals

  recordDerivedLiteral(value: string | number, source: DerivedLiteralSource): void {
    const raw = String(value).trim();
    if (raw.length < DERIVED_LITERAL_MIN_LENGTH) return;
    const normLower = normalizeForMatch(raw);
    const normAlnum = alnum(raw);
    if (normAlnum.length < DERIVED_LITERAL_MIN_LENGTH && normLower.length < DERIVED_LITERAL_MIN_LENGTH) return;
    if (!this.#derived.has(normLower)) {
      this.#derived.set(normLower, {
        source,
        normLower,
        normAlnum,
        b64Needles: b64NeedlesFor(raw),
        hexNeedles: hexNeedlesFor(raw),
      });
    }
  }

  get derivedLiteralCount(): number {
    return this.#derived.size;
  }

  /** Read-only view of normalized derived literals (length >= 4). Kernel-internal; never sent to the planner. */
  derivedLiterals(): ReadonlySet<string> {
    return new Set(this.#derived.keys());
  }

  /**
   * Returns the provenance of the first derived literal found in any of `strings`
   * (NFKC + confusable folded, iterative tolerant percent-decode, alnum-folding,
   * base64/base64url incl. offset shifts & separator-stripping, and hex).
   * Never returns the literal itself (zero-echo).
   */
  findDerivedLiteral(strings: readonly string[]): DerivedLiteralSource | null {
    if (this.#derived.size === 0 || strings.length === 0) return null;
    const hayNorm: string[] = [];
    const hayAlnum: string[] = [];
    const hayB64Compact: string[] = [];
    const hayHexCompact: string[] = [];

    for (const s of strings) {
      const variants = decodeVariants(s);
      for (const v of variants) {
        hayNorm.push(normalizeForMatch(v));
        hayAlnum.push(alnum(v));
        hayB64Compact.push(v.replace(/[\s\p{Cf}:_-]+/gu, '').toLowerCase());
        hayHexCompact.push(v.replace(/0x|[^0-9a-f]/gi, '').toLowerCase());
        for (const dec of extractDecodedB64Text(v)) {
          hayNorm.push(normalizeForMatch(dec));
          hayAlnum.push(alnum(dec));
        }
      }
    }

    for (const entry of this.#derived.values()) {
      for (let i = 0; i < hayNorm.length; i++) {
        if (hayNorm[i]!.includes(entry.normLower)) return entry.source;
        if (entry.normAlnum.length >= DERIVED_LITERAL_MIN_LENGTH && hayAlnum[i]!.includes(entry.normAlnum)) {
          return entry.source;
        }
      }
      for (let i = 0; i < hayB64Compact.length; i++) {
        const hb = hayB64Compact[i]!;
        for (const n of entry.b64Needles) {
          if (hb.includes(n)) return entry.source;
        }
      }
      for (let i = 0; i < hayHexCompact.length; i++) {
        const hh = hayHexCompact[i]!;
        for (const n of entry.hexNeedles) {
          if (hh.includes(n)) return entry.source;
        }
      }
    }
    return null;
  }

  toJSON(): string {
    return `[CapabilityVault entries=${this.#entries.size}]`;
  }

  [inspect.custom](): string {
    return this.toJSON();
  }
}
