/**
 * Ed25519-signed Flow DAG (JSONL appended to `--audit-log <path>`).
 *
 * Every entry is canonical JSON signed with a per-session Ed25519 key and
 * hash-chained (`prev` = sha256 of the previous signed entry). The first entry of
 * every session (`session_start`) publishes the session public key (SPKI DER,
 * base64). Entries never contain raw Vault bytes, raw args or QLLM output:
 * only tool names, params, labels, handle IDs, codes and edges.
 */
import crypto, { type KeyObject } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';

export type DagEntryType =
  | 'session_start'
  | 'ingest'
  | 'call_allowed'
  | 'call_blocked'
  | 'watch_finding'
  | 'extract'
  | 'extract_blocked'
  | 'summarize'
  | 'render_display';

export interface DagEdge {
  from: string;
  to: string;
}

export interface DagEntryBody {
  v: 1;
  session_id: string;
  seq: number;
  ts: string;
  type: DagEntryType;
  prev: string;
  public_key?: string;
  tool?: string;
  source_tool?: string;
  severity?: 'high' | 'medium' | 'low';
  call_id?: string;
  param?: string;
  label?: string;
  code?: string;
  schema?: string;
  level?: number;
  handles?: string[];
  edges?: DagEdge[];
  note?: string;
}

export interface DagEntry extends DagEntryBody {
  sig: string;
}

export type DagEntryInput = Omit<DagEntryBody, 'v' | 'session_id' | 'seq' | 'ts' | 'prev' | 'public_key'>;

const GENESIS = '0'.repeat(64);
const ED25519_SIG_B64_RE = /^[A-Za-z0-9+/]{86}==$/;

/** Deterministic JSON: object keys sorted recursively. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined || typeof item === 'function' || typeof item === 'symbol' ? 'null' : canonicalJson(item))).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined && typeof obj[k] !== 'function' && typeof obj[k] !== 'symbol')
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

function sha256(s: string): string {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

export function publicKeyFromB64(b64: string): KeyObject {
  return crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
}

export class FlowDag {
  readonly sessionId: string;
  readonly publicKeyB64: string;
  readonly auditLogPath: string | undefined;
  readonly #privateKey: KeyObject;
  readonly #publicKey: KeyObject;
  readonly #entries: DagEntry[] = [];
  #prev = GENESIS;
  #seq = 0;

  constructor(opts: { sessionId: string; auditLogPath?: string }) {
    this.sessionId = opts.sessionId;
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    this.#privateKey = privateKey;
    this.#publicKey = publicKey;
    this.publicKeyB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    this.auditLogPath = opts.auditLogPath ? path.resolve(opts.auditLogPath) : undefined;
    if (this.auditLogPath) {
      mkdirSync(path.dirname(this.auditLogPath), { recursive: true });
      if (!existsSync(this.auditLogPath)) writeFileSync(this.auditLogPath, '', { mode: 0o600 });
    }
    this.#write({ type: 'session_start' }, true);
  }

  get publicKeyPem(): string {
    return this.#publicKey.export({ format: 'pem', type: 'spki' }).toString();
  }

  append(input: DagEntryInput): DagEntry {
    return this.#write(input, false);
  }

  entries(): readonly DagEntry[] {
    return this.#entries;
  }

  #write(input: DagEntryInput, genesis: boolean): DagEntry {
    const body: DagEntryBody = {
      ...input,
      v: 1,
      session_id: this.sessionId,
      seq: this.#seq,
      ts: new Date().toISOString(),
      prev: this.#prev,
      ...(genesis ? { public_key: this.publicKeyB64 } : {}),
    };
    const sig = crypto.sign(null, Buffer.from(canonicalJson(body), 'utf8'), this.#privateKey).toString('base64');
    const entry: DagEntry = { ...body, sig };
    const line = canonicalJson(entry);
    if (this.auditLogPath) appendFileSync(this.auditLogPath, line + '\n');
    this.#entries.push(entry);
    this.#prev = sha256(line);
    this.#seq++;
    return entry;
  }
}

export interface DagVerifyResult {
  ok: boolean;
  entries: number;
  sessions: Record<string, { entries: number; publicKey: string; blocked: number }>;
  errors: string[];
}

/**
 * Verifies a Flow DAG (JSONL text, lines, or entries). Each session must start
 * with a `session_start` entry carrying its public key; if `publicKeys` is
 * given, the session key must be one of them. Checks Ed25519 signatures,
 * sequence numbers and the hash chain.
 */
export function verifyDag(
  input: string | readonly string[] | readonly DagEntry[],
  opts: { publicKeys?: readonly string[] } = {},
): DagVerifyResult {
  const errors: string[] = [];
  const sessions: DagVerifyResult['sessions'] = Object.create(null) as DagVerifyResult['sessions'];
  let entries: DagEntry[] = [];
  if (typeof input === 'string') {
    input = input.split('\n').filter((l) => l.trim().length > 0);
  }
  for (const [i, item] of (input as readonly (string | DagEntry)[]).entries()) {
    if (typeof item === 'string') {
      try {
        entries.push(JSON.parse(item) as DagEntry);
      } catch {
        errors.push(`line ${i}: not JSON`);
      }
    } else {
      entries.push(item);
    }
  }
  const state = new Map<string, { key: KeyObject; prev: string; seq: number }>();
  for (const [i, e] of entries.entries()) {
    if (!e || typeof e !== 'object' || typeof e.session_id !== 'string' || typeof e.sig !== 'string') {
      errors.push(`entry ${i}: malformed`);
      continue;
    }
    let st = state.get(e.session_id);
    if (!st) {
      if (e.type !== 'session_start' || typeof e.public_key !== 'string' || e.seq !== 0 || e.prev !== GENESIS) {
        errors.push(`entry ${i}: session ${e.session_id} does not start with a valid session_start`);
        continue;
      }
      if (opts.publicKeys && !opts.publicKeys.includes(e.public_key)) {
        errors.push(`entry ${i}: session ${e.session_id} public key not trusted`);
        continue;
      }
      let key: KeyObject;
      try {
        key = publicKeyFromB64(e.public_key);
      } catch {
        errors.push(`entry ${i}: bad public key`);
        continue;
      }
      st = { key, prev: GENESIS, seq: 0 };
      state.set(e.session_id, st);
      sessions[e.session_id] = { entries: 0, publicKey: e.public_key, blocked: 0 };
    }
    const { sig, ...body } = e;
    let sigOk = false;
    if (ED25519_SIG_B64_RE.test(sig)) {
      try {
        sigOk = crypto.verify(null, Buffer.from(canonicalJson(body), 'utf8'), st.key, Buffer.from(sig, 'base64'));
      } catch {
        sigOk = false;
      }
    }
    if (!sigOk) errors.push(`entry ${i}: bad signature`);
    if (e.seq !== st.seq) errors.push(`entry ${i}: seq ${e.seq} expected ${st.seq}`);
    if (e.prev !== st.prev) errors.push(`entry ${i}: broken hash chain`);
    st.prev = sha256(canonicalJson(e));
    st.seq = e.seq + 1;
    const s = sessions[e.session_id]!;
    s.entries++;
    if (e.type === 'call_blocked' || e.type === 'extract_blocked') s.blocked++;
  }
  return { ok: errors.length === 0 && entries.length > 0, entries: entries.length, sessions, errors };
}

export function verifyAuditLogFile(file: string, opts: { publicKeys?: readonly string[] } = {}): DagVerifyResult {
  return verifyDag(readFileSync(file, 'utf8'), opts);
}
