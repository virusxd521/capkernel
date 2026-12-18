/**
 * Deterministic IFC evaluator (<1ms/call) + default-seal rule.
 *
 * Label lattice: TRUSTED < TRUSTED_DERIVED < UNTRUSTED < TAINTED_DISPLAY_ONLY
 */
import {
  dereferenceValue,
  guardArguments,
  type HandleResolver,
  type ParamFlow,
  defang,
} from '../crypto/handles.js';
import { capError, type CapError, type ProvenanceRef } from '../errors.js';
import type { CapabilityVault, Provenance } from '../vault/capability-vault.js';
import {
  BARE_EMAIL_RE,
  INTERNAL_ID_RE,
  ISO_DATETIME_RE,
  ISO_DATE_RE,
  validateNamed,
} from './named-schemas.js';
import { blocksDerivedLiterals, type ParamPolicy, type StructuralType, type ToolPolicy } from './schema.js';

export const LABELS = ['TRUSTED', 'TRUSTED_DERIVED', 'UNTRUSTED', 'TAINTED_DISPLAY_ONLY'] as const;
export type Label = (typeof LABELS)[number];

const RANK: Record<Label, number> = {
  TRUSTED: 0,
  TRUSTED_DERIVED: 1,
  UNTRUSTED: 2,
  TAINTED_DISPLAY_ONLY: 3,
};

export function labelRank(l: Label): number {
  return RANK[l];
}

export function isLabel(v: unknown): v is Label {
  return typeof v === 'string' && (LABELS as readonly string[]).includes(v);
}

/** Lattice join (least upper bound). join() of nothing is TRUSTED. */
export function joinLabels(...labels: Label[]): Label {
  let best: Label = 'TRUSTED';
  for (const l of labels) {
    if (RANK[l] > RANK[best]) best = l;
  }
  return best;
}

export function leq(a: Label, b: Label): boolean {
  return RANK[a] <= RANK[b];
}

// ------------------------------------------------------------------ call evaluation

export type CallDecision =
  | { allowed: true; args: Record<string, unknown>; flows: ParamFlow[] }
  | { allowed: false; error: CapError; flows: ParamFlow[]; blockedParam?: string; blockedRefs: ProvenanceRef[] };

const UNDECLARED_TRUSTED_ONLY: ParamPolicy = { allowed_labels: ['TRUSTED'], opaque_passthrough: false };
const UNDECLARED_TRUSTED_OR_DERIVED: ParamPolicy = { allowed_labels: ['TRUSTED', 'TRUSTED_DERIVED'], opaque_passthrough: false };

function provenanceOf(flow: ParamFlow): ProvenanceRef[] {
  return flow.refs.map((r) => ({ handle_id: r.id, source_tool: r.sourceTool, label: r.label }));
}

/**
 * Evaluates one tool call against the policy. On success returns the
 * Level-0-dereferenced arguments (single-pass, on parsed JS strings).
 */
export function evaluateCall(
  tool: string,
  policy: ToolPolicy,
  args: unknown,
  vault: CapabilityVault,
): CallDecision {
  const guard = guardArguments(args, vault);
  if (!guard.ok) {
    return {
      allowed: false,
      flows: [],
      blockedRefs: [],
      ...(guard.param ? { blockedParam: guard.param } : {}),
      error: capError({ code: guard.code, tool, ...(guard.param ? { param: guard.param } : {}), reason: guard.reason }),
    };
  }
  const flows = [...guard.params.values()];
  const block = (flow: ParamFlow, reason: string, code: CapError['code'] = 'CAP_POLICY_BLOCKED'): CallDecision => ({
    allowed: false,
    flows,
    blockedParam: flow.param,
    blockedRefs: provenanceOf(flow),
    error: capError({ code, tool, param: flow.param, label: flow.label, reason, provenance: provenanceOf(flow) }),
  });

  for (const flow of flows) {
    let pp = Object.hasOwn(policy.params, flow.param) ? policy.params[flow.param] : undefined;
    if (!pp) {
      if (policy.undeclared_params === 'deny') return block(flow, 'undeclared parameter');
      pp = policy.undeclared_params === 'trusted_only' ? UNDECLARED_TRUSTED_ONLY : UNDECLARED_TRUSTED_OR_DERIVED;
    }
    // Level 2 output is display-only: hard-blocked from ALL tool args, including opaque pass-through.
    if (flow.label === 'TAINTED_DISPLAY_ONLY') return block(flow, 'display-only handle cannot flow into tool arguments');
    if (flow.label === 'UNTRUSTED') {
      if (!pp.opaque_passthrough) return block(flow, 'untrusted handle into non-opaque parameter');
    } else if (!pp.allowed_labels.includes(flow.label)) {
      return block(flow, 'label not allowed for parameter');
    }
    if (blocksDerivedLiterals(pp)) {
      if (flow.refs.length > 0) return block(flow, 'handle in trusted-only parameter');
      if (vault.findDerivedLiteral(flow.strings)) return block(flow, 'derived literal in trusted-only parameter');
    }
  }

  const derefArgs = dereferenceValue(args, vault as HandleResolver) as Record<string, unknown>;

  for (const flow of flows) {
    const pp = Object.hasOwn(policy.params, flow.param) ? policy.params[flow.param] : undefined;
    if (!pp?.schema) continue;
    const v = derefArgs[flow.param];
    if (v === undefined || v === null) continue;
    const values = Array.isArray(v) ? v : [v];
    for (const item of values) {
      if (!validateNamed(pp.schema, item, pp.enum_values).ok) {
        return {
          allowed: false,
          flows,
          blockedParam: flow.param,
          blockedRefs: provenanceOf(flow),
          error: capError({
            code: 'CAP_PARAM_SCHEMA_VIOLATION',
            tool,
            param: flow.param,
            label: flow.label,
            schema: pp.schema,
            reason: 'parameter value does not match kernel schema',
            provenance: provenanceOf(flow),
          }),
        };
      }
    }
  }
  return { allowed: true, args: derefArgs, flows };
}

// ------------------------------------------------------------------ default-seal rule

/** Object keys we pass through as-is; anything else is itself sealed. */
const SAFE_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const DISPLAY_EMAIL_RE = /^\s*(.*?)\s*<\s*([^<>\s]+)\s*>\s*$/s;
const MAX_SEAL_DEPTH = 64;

export interface SealResult {
  value: unknown;
  minted: string[];
  unsealed: number;
}

export function isSealedSource(policy: ToolPolicy): boolean {
  return !policy.classification.includes('TRUSTED_SOURCE') || policy.classification.includes('UNTRUSTED_SOURCE');
}

function structuralOk(type: StructuralType, v: unknown): boolean {
  if (typeof type === 'object') return typeof v === 'string' && type.enum.includes(v);
  switch (type) {
    case 'number':
      return typeof v === 'number' && Number.isFinite(v);
    case 'boolean':
      return typeof v === 'boolean';
    case 'iso_date':
      return typeof v === 'string' && ISO_DATE_RE.test(v);
    case 'iso_datetime':
      return typeof v === 'string' && (ISO_DATETIME_RE.test(v) || ISO_DATE_RE.test(v));
    case 'internal_id':
      return (typeof v === 'string' && INTERNAL_ID_RE.test(v)) || (typeof v === 'number' && Number.isSafeInteger(v));
    case 'bare_email':
      return typeof v === 'string' && v.length <= 254 && BARE_EMAIL_RE.test(v);
  }
}

/**
 * Default-seal rule for UNTRUSTED_SOURCE outputs (spec §3): every string (and
 * every non-allowlisted primitive) becomes an UNTRUSTED `@cap:` handle. Only
 * policy-allowlisted structural fields that pass strict regexes stay unsealed.
 * Display names on allowlisted emails are stripped and sealed separately.
 *
 * TRUSTED_SOURCE outputs are only defanged.
 */
export function defaultSeal(value: unknown, policy: ToolPolicy, vault: CapabilityVault, prov: Provenance): SealResult {
  const minted: string[] = [];
  let unsealed = 0;
  if (!isSealedSource(policy)) {
    return { value: defangDeep(value, 0), minted, unsealed };
  }
  const allow = policy.output.allowlist;
  const seal = (raw: string): string => {
    const h = vault.seal(raw, 'UNTRUSTED', prov);
    minted.push(h.slice(5, 13));
    return h;
  };
  const keep = <T>(v: T): T => {
    unsealed++;
    return v;
  };

  const walk = (v: unknown, key: string | null, depth: number): unknown => {
    if (depth > MAX_SEAL_DEPTH) return seal(JSON.stringify(v) ?? '');
    if (v === null || v === undefined) return null;
    const type = key !== null && Object.hasOwn(allow, key) ? allow[key] : undefined;
    if (typeof v === 'string') {
      if (v === '') return '';
      if (type && structuralOk(type, v)) return keep(v);
      if (type === 'bare_email') {
        // "Display Name <addr>" -> strip display name (sealed separately by the object walker).
        const m = DISPLAY_EMAIL_RE.exec(v);
        if (m && structuralOk('bare_email', m[2])) return keep(m[2]!);
      }
      return seal(v);
    }
    if (typeof v === 'number' || typeof v === 'boolean') {
      if (type && structuralOk(type, v)) return keep(v);
      return seal(String(v));
    }
    if (Array.isArray(v)) return v.map((item) => walk(item, key, depth + 1));
    if (typeof v === 'object') {
      const out: Record<string, unknown> = {};
      const define = (k: string, val: unknown): void => {
        Object.defineProperty(out, k, { value: val, enumerable: true, writable: true, configurable: true });
      };
      let sealedKeys = 0;
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        if (!SAFE_KEY_RE.test(k) && !(k.length <= 254 && BARE_EMAIL_RE.test(k))) {
          define(`sealed_key_${sealedKeys++}`, { key: seal(k), value: walk(child, null, depth + 1) });
          continue;
        }
        define(k, walk(child, k, depth + 1));
        if (Object.hasOwn(allow, k) && allow[k] === 'bare_email' && typeof child === 'string' && !structuralOk('bare_email', child)) {
          const m = DISPLAY_EMAIL_RE.exec(child);
          if (m && structuralOk('bare_email', m[2]) && m[1]) {
            define(`${k}_display_name`, seal(m[1].replace(/^"|"$/g, '')));
          }
        }
      }
      return out;
    }
    // bigint / function / symbol cannot come from JSON; seal their string form defensively.
    return seal(String(v));
  };

  return { value: walk(value, null, 0), minted, unsealed };
}

function defangDeep(v: unknown, depth: number): unknown {
  if (depth > MAX_SEAL_DEPTH) return null;
  if (typeof v === 'string') return defang(v);
  if (Array.isArray(v)) return v.map((x) => defangDeep(x, depth + 1));
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
      Object.defineProperty(out, defang(k), { value: defangDeep(child, depth + 1), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }
  return v;
}
