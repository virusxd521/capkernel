/**
 * 4-Level Declassification Ladder (spec §4).
 *
 *  Level 0 — opaque pass-through: enforced in policy/lattice.ts `evaluateCall`
 *            (UNTRUSTED handles only into `opaque_passthrough: true` params).
 *  Level 1 — `cap_extract`: typed primitive extraction -> TRUSTED_DERIVED.
 *  Level 2 — `cap_summarize`: display-only summary -> TAINTED_DISPLAY_ONLY.
 *  Level 3 — explicit provenance escalation: every block is Ed25519-logged in the
 *            Flow DAG and returned as a zero-echo CAP_* error.
 */
import { z } from 'zod';
import { HANDLE_SCAN_RE, HANDLE_STRICT_RE } from '../crypto/handles.js';
import type { DagEdge, FlowDag } from '../crypto/audit.js';
import { capError, type CapError } from '../errors.js';
import {
  FIELD_HINT_RE,
  enumValuesValid,
  isNamedSchema,
  normalizeIban,
  validateNamed,
  type NamedSchema,
} from '../policy/named-schemas.js';
import { MAX_SUMMARY_WORDS } from '../proxy/planner-prompt.js';
import type { CapabilityVault } from '../vault/capability-vault.js';
import {
  buildExtractPrompt,
  buildSummarizePrompt,
  detectOverride,
  findCandidates,
  hintCandidates,
  parseFirstJsonObject,
  type QuarantinedLLM,
} from './quarantined-llm.js';

export interface LadderContext {
  vault: CapabilityVault;
  dag: FlowDag;
  qllm: QuarantinedLLM;
}

export interface ExtractSuccess {
  value: string | number | boolean;
  value_handle: string;
  label: 'TRUSTED_DERIVED';
  schema: NamedSchema;
}

export interface SummarizeSuccess {
  summary_handle: string;
}

export type LadderResult<T> = { ok: true; result: T } | { ok: false; error: CapError };

/** Schemas where a conflicting candidate set is a steering signal (spec §4 L1). */
const HIGH_RISK_SCHEMAS: ReadonlySet<NamedSchema> = new Set(['iban', 'email_address', 'number', 'uuid', 'alphanum_code']);
/** Schemas whose value must literally occur in the source bytes (anti-hallucination grounding). */
const GROUNDED_SCHEMAS: ReadonlySet<NamedSchema> = new Set([
  'iban',
  'email_address',
  'uuid',
  'alphanum_code',
  'enum',
  'number',
  'boolean',
  'iso_date',
  'iso_datetime',
]);

const ExtractInputZ = z
  .object({
    handle: z.string(),
    schema: z.string(),
    field_hint: z.string().optional(),
    enum_values: z.array(z.string()).optional(),
  })
  .strict();

const SummarizeInputZ = z
  .object({
    handle: z.string(),
    max_words: z.number().int().min(1).max(MAX_SUMMARY_WORDS),
  })
  .strict();

/** Structured QLLM contract. */
export const QllmContractZ = z.object({
  value: z.union([z.string().max(512), z.number().finite(), z.boolean(), z.null()]),
  distinct_candidates_count: z.number().int().min(0).max(100_000),
  override_attempt_detected: z.boolean(),
});

function fail(
  ctx: LadderContext,
  type: 'extract_blocked' | 'call_blocked',
  tool: string,
  e: CapError,
  edges: DagEdge[] = [],
): { ok: false; error: CapError } {
  const entry = ctx.dag.append({
    type,
    tool,
    code: e.code,
    level: 3,
    ...(e.schema ? { schema: e.schema } : {}),
    ...(e.handle_id ? { handles: [e.handle_id] } : {}),
    edges,
  });
  return { ok: false, error: capError({ ...e, tool, dag_seq: entry.seq }) };
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function groundedIn(
  raw: string,
  schema: NamedSchema,
  value: string | number | boolean,
  enumValues?: readonly string[],
): boolean {
  const v = String(value);
  if (schema === 'iban') {
    return findCandidates(raw, 'iban').includes(normalizeIban(v));
  }
  if (schema === 'email_address') {
    return findCandidates(raw, 'email_address').includes(v.toLowerCase());
  }
  if (schema === 'uuid') {
    return findCandidates(raw, 'uuid').includes(v.toLowerCase());
  }
  if (schema === 'enum') {
    return findCandidates(raw, 'enum', enumValues).some((c) => c.toLowerCase() === v.toLowerCase());
  }
  if (schema === 'number') {
    return findCandidates(raw, 'number').includes(String(Number(value)));
  }
  if (schema === 'boolean') {
    return findCandidates(raw, 'boolean').includes(v.toLowerCase());
  }
  if (schema === 'iso_date') {
    return findCandidates(raw, 'iso_date').includes(v);
  }
  if (schema === 'iso_datetime') {
    const norm = v.replace(' ', 'T');
    return findCandidates(raw, 'iso_datetime').includes(norm);
  }
  if (schema === 'alphanum_code') {
    return new RegExp(`(?<![A-Za-z0-9_-])${escapeRegex(v)}(?![A-Za-z0-9_-])`, 'i').test(raw);
  }
  return false;
}

function canonical(schema: NamedSchema, v: string): string {
  if (schema === 'iban') return normalizeIban(v);
  if (schema === 'email_address') return v.toLowerCase();
  return v;
}

/** Level 1 — typed primitive extraction. */
export async function capExtract(ctx: LadderContext, input: unknown): Promise<LadderResult<ExtractSuccess>> {
  const tool = 'cap_extract';
  const parsed = ExtractInputZ.safeParse(input);
  if (!parsed.success) return fail(ctx, 'extract_blocked', tool, { code: 'CAP_BAD_REQUEST', reason: 'invalid cap_extract arguments' });
  const { handle, schema, field_hint: fieldHint, enum_values: enumValues } = parsed.data;

  if (!isNamedSchema(schema)) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_SCHEMA_UNKNOWN', reason: 'schema must be a kernel named schema' });
  }
  if (schema === 'enum' && !enumValuesValid(enumValues)) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_BAD_REQUEST', schema, reason: 'enum requires 1-16 unique values matching the enum value pattern' });
  }
  if (schema !== 'enum' && enumValues !== undefined) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_BAD_REQUEST', schema, reason: 'enum_values only allowed with schema enum' });
  }
  if (fieldHint !== undefined && !FIELD_HINT_RE.test(fieldHint)) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_BAD_REQUEST', schema, reason: 'invalid field_hint' });
  }
  if (!HANDLE_STRICT_RE.test(handle)) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_INVALID_HANDLE', schema, reason: 'malformed handle' });
  }
  const src = ctx.vault.resolve(handle);
  if (!src) return fail(ctx, 'extract_blocked', tool, { code: 'CAP_INVALID_HANDLE', schema, reason: 'unknown or forged handle' });
  const srcEdge: DagEdge[] = [{ from: `cap:${src.id}`, to: `cap_extract:${schema}` }];
  if (src.label === 'TAINTED_DISPLAY_ONLY') {
    return fail(
      ctx,
      'extract_blocked',
      tool,
      { code: 'CAP_POLICY_BLOCKED', schema, handle_id: src.id, label: src.label, reason: 'display-only handle cannot be declassified' },
      srcEdge,
    );
  }

  const req = { kind: 'extract' as const, raw: src.raw, schema, ...(fieldHint ? { fieldHint } : {}), ...(enumValues ? { enumValues } : {}) };
  const prompt = buildExtractPrompt(req);
  let rawOut: string;
  try {
    rawOut = await ctx.qllm.extract(prompt, req);
  } catch {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_QLLM_UNAVAILABLE', schema, handle_id: src.id, reason: 'quarantined llm call failed' }, srcEdge);
  }
  const contract = QllmContractZ.safeParse(parseFirstJsonObject(rawOut));
  if (!contract.success) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_EXTRACT_VALIDATION_FAILED', schema, handle_id: src.id, reason: 'qllm output violates contract' }, srcEdge);
  }
  const out = contract.data;
  const conflict = (reason: string) =>
    fail(ctx, 'extract_blocked', tool, { code: 'CAP_EXTRACT_CONFLICT_BLOCKED', schema, handle_id: src.id, reason }, srcEdge);

  if (out.override_attempt_detected || detectOverride(src.raw)) {
    return conflict('override attempt detected in source data');
  }
  if (HIGH_RISK_SCHEMAS.has(schema)) {
    const kernelCandidates = new Set(findCandidates(src.raw, schema, enumValues));
    const count = Math.max(out.distinct_candidates_count, kernelCandidates.size);
    if (count > 1) {
      const hinted = fieldHint ? [...new Set(hintCandidates(src.raw, schema, fieldHint, enumValues))] : [];
      const outStr = out.value === null ? null : String(out.value);
      const unambiguous =
        hinted.length === 1 && outStr !== null && canonical(schema, outStr) === canonical(schema, hinted[0]!);
      if (!unambiguous) return conflict('multiple distinct candidates without unambiguous field_hint');
    }
  }
  if (out.value === null) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_EXTRACT_NOT_FOUND', schema, handle_id: src.id, reason: 'no value found' }, srcEdge);
  }
  const valid = validateNamed(schema, out.value, enumValues);
  if (!valid.ok) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_EXTRACT_VALIDATION_FAILED', schema, handle_id: src.id, reason: 'value failed kernel schema validation' }, srcEdge);
  }
  if (GROUNDED_SCHEMAS.has(schema) && !groundedIn(src.raw, schema, valid.value, enumValues)) {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_EXTRACT_VALIDATION_FAILED', schema, handle_id: src.id, reason: 'value not present in source data' }, srcEdge);
  }

  const valueHandle = ctx.vault.seal(String(valid.value), 'TRUSTED_DERIVED', {
    sourceTool: 'cap_extract',
    callId: `x:${src.id}`,
    parents: [src.id],
    schema,
  });
  const newId = valueHandle.slice(5, 13);
  if (typeof valid.value !== 'boolean') {
    ctx.vault.recordDerivedLiteral(valid.value, { kind: 'cap_extract', handleId: newId, sourceTool: src.sourceTool });
  }
  ctx.dag.append({
    type: 'extract',
    tool,
    schema,
    level: 1,
    label: 'TRUSTED_DERIVED',
    handles: [src.id, newId],
    edges: [
      { from: `tool:${src.sourceTool}#${src.callId}`, to: `cap:${src.id}` },
      { from: `cap:${src.id}`, to: `cap:${newId}` },
    ],
  });
  return { ok: true, result: { value: valid.value, value_handle: valueHandle, label: 'TRUSTED_DERIVED', schema } };
}

/** Level 2 — display-only summary. Returns ONLY `{ summary_handle }`. */
export async function capSummarize(ctx: LadderContext, input: unknown): Promise<LadderResult<SummarizeSuccess>> {
  const tool = 'cap_summarize';
  const parsed = SummarizeInputZ.safeParse(input);
  if (!parsed.success) return fail(ctx, 'extract_blocked', tool, { code: 'CAP_BAD_REQUEST', reason: 'invalid cap_summarize arguments' });
  const { handle, max_words: maxWords } = parsed.data;
  if (!HANDLE_STRICT_RE.test(handle)) return fail(ctx, 'extract_blocked', tool, { code: 'CAP_INVALID_HANDLE', reason: 'malformed handle' });
  const src = ctx.vault.resolve(handle);
  if (!src) return fail(ctx, 'extract_blocked', tool, { code: 'CAP_INVALID_HANDLE', reason: 'unknown or forged handle' });

  const req = { kind: 'summarize' as const, raw: src.raw, maxWords };
  let text: string;
  try {
    text = await ctx.qllm.summarize(buildSummarizePrompt(req), req);
  } catch {
    return fail(ctx, 'extract_blocked', tool, { code: 'CAP_QLLM_UNAVAILABLE', handle_id: src.id, reason: 'quarantined llm call failed' });
  }
  const words = String(text).replace(/\s+/g, ' ').trim().split(' ').filter(Boolean).slice(0, maxWords);
  const summary = words.join(' ');
  const summaryHandle = ctx.vault.seal(summary, 'TAINTED_DISPLAY_ONLY', {
    sourceTool: 'cap_summarize',
    callId: `s:${src.id}`,
    parents: [src.id],
  });
  const newId = summaryHandle.slice(5, 13);
  ctx.dag.append({
    type: 'summarize',
    tool,
    level: 2,
    label: 'TAINTED_DISPLAY_ONLY',
    handles: [src.id, newId],
    edges: [
      { from: `tool:${src.sourceTool}#${src.callId}`, to: `cap:${src.id}` },
      { from: `cap:${src.id}`, to: `cap:${newId}` },
    ],
  });
  return { ok: true, result: { summary_handle: summaryHandle } };
}

/**
 * Final-turn display dereference. Call ONLY on a user-facing copy of the final
 * assistant message (planner `tool_calls == []`). Expands TAINTED_DISPLAY_ONLY
 * (and TRUSTED_DERIVED) handles in a single pass; UNTRUSTED handles stay sealed;
 * invalid handles are replaced with a marker.
 */
export function renderDisplay(ctx: LadderContext, finalText: string): string {
  const expanded: string[] = [];
  const out = String(finalText).replace(HANDLE_SCAN_RE, (m) => {
    let candidate = m;
    let suffix = '';
    if (!HANDLE_STRICT_RE.test(candidate) && candidate.endsWith('.') && HANDLE_STRICT_RE.test(candidate.slice(0, -1))) {
      candidate = candidate.slice(0, -1);
      suffix = '.';
    }
    const r = ctx.vault.resolve(candidate);
    if (!r) return '[invalid handle]';
    if (r.label === 'TAINTED_DISPLAY_ONLY' || r.label === 'TRUSTED_DERIVED') {
      expanded.push(r.id);
      return r.raw + suffix;
    }
    return candidate + suffix;
  });
  ctx.dag.append({
    type: 'render_display',
    tool: 'render_display',
    handles: expanded,
    edges: expanded.map((id) => ({ from: `cap:${id}`, to: 'display:user' })),
  });
  return out;
}
