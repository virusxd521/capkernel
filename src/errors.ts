/**
 * Zero-echo CAP_* error model.
 *
 * CAP_* errors carry ONLY: error codes, tool / param names, labels, handle IDs,
 * schema names and DAG sequence numbers. They never carry raw Vault bytes,
 * raw argument values or raw QLLM output.
 */
import type { Label } from './policy/lattice.js';

export type CapErrorCode =
  | 'CAP_INVALID_HANDLE'
  | 'CAP_POLICY_BLOCKED'
  | 'CAP_UNKNOWN_TOOL'
  | 'CAP_BAD_REQUEST'
  | 'CAP_PARAM_SCHEMA_VIOLATION'
  | 'CAP_SCHEMA_UNKNOWN'
  | 'CAP_EXTRACT_CONFLICT_BLOCKED'
  | 'CAP_EXTRACT_VALIDATION_FAILED'
  | 'CAP_EXTRACT_NOT_FOUND'
  | 'CAP_QLLM_UNAVAILABLE'
  | 'CAP_UPSTREAM_ERROR'
  | 'CAP_SESSION_UNKNOWN';

export interface ProvenanceRef {
  handle_id: string;
  source_tool: string;
  label: Label;
}

export interface CapError {
  code: CapErrorCode;
  tool?: string;
  param?: string;
  label?: Label;
  schema?: string;
  handle_id?: string;
  reason: string;
  provenance?: ProvenanceRef[];
  dag_seq?: number;
}

export class CapKernelError extends Error {
  readonly cap: CapError;
  constructor(cap: CapError) {
    super(`${cap.code}: ${cap.reason}`);
    this.cap = cap;
  }
}

const REASON_RE = /^[a-z0-9_ ,.:/()-]{0,120}$/i;

/** Defensive scrub: reasons must be short fixed vocabulary strings. */
export function capError(e: CapError): CapError {
  const out: CapError = { code: e.code, reason: REASON_RE.test(e.reason) ? e.reason : 'blocked' };
  if (e.tool !== undefined) out.tool = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(e.tool) ? e.tool : '[tool]';
  if (e.param !== undefined) out.param = /^[A-Za-z0-9_.-]{1,64}$/.test(e.param) ? e.param : '[param]';
  if (e.label !== undefined) out.label = e.label;
  if (e.schema !== undefined) out.schema = e.schema;
  if (e.handle_id !== undefined) out.handle_id = /^[0-9a-f]{8}$/.test(e.handle_id) ? e.handle_id : '[id]';
  if (e.provenance !== undefined) out.provenance = e.provenance;
  if (e.dag_seq !== undefined) out.dag_seq = e.dag_seq;
  return out;
}
