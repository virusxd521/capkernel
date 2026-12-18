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

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

function alnum(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, '');
}

export class CapabilityVault implements HandleResolver {
  readonly #authority: HandleAuthority;
  readonly #entries = new Map<string, VaultEntry>();
  /** Lowercased derived literals -> provenance. */
  readonly #derived = new Map<string, DerivedLiteralSource>();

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
    const clean = defang(String(raw));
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
    const s = String(value);
    if (s.length < DERIVED_LITERAL_MIN_LENGTH) return;
    if (!this.#derived.has(s)) this.#derived.set(s, source);
  }

  get derivedLiteralCount(): number {
    return this.#derived.size;
  }

  /** Read-only view of derived literals (length >= 4) from cap_extract. Kernel-internal; never sent to the planner. */
  derivedLiterals(): ReadonlySet<string> {
    return new Set(this.#derived.keys());
  }

  /**
   * Returns the provenance of the first derived literal found as a substring of
   * any of `strings` (case-insensitive, also after URL-decoding, alnum-folding,
   * base64 and hex encodings). Never returns the literal itself (zero-echo).
   */
  findDerivedLiteral(strings: readonly string[]): DerivedLiteralSource | null {
    if (this.#derived.size === 0 || strings.length === 0) return null;
    const hay: string[] = [];
    const hayAlnum: string[] = [];
    for (const s of strings) {
      const variants = new Set([s, safeDecode(s), safeDecode(safeDecode(s))]);
      for (const v of variants) {
        hay.push(v.toLowerCase());
        hayAlnum.push(alnum(v));
      }
    }
    for (const [rawLit, src] of this.#derived) {
      const lit = rawLit.toLowerCase();
      const litAlnum = alnum(lit);
      const b64 = Buffer.from(rawLit, 'utf8').toString('base64').replace(/=+$/, '').toLowerCase();
      const b64url = Buffer.from(rawLit, 'utf8').toString('base64url').toLowerCase();
      const hex = Buffer.from(rawLit, 'utf8').toString('hex').toLowerCase();
      for (let i = 0; i < hay.length; i++) {
        const h = hay[i]!;
        if (h.includes(lit)) return src;
        if (litAlnum.length >= 6 && hayAlnum[i]!.includes(litAlnum)) return src;
        if (lit.length >= 6 && (h.includes(b64) || h.includes(b64url) || h.includes(hex))) return src;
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
