/**
 * Bootstrap classifier for MCP `tools/list` schemas.
 *
 * Used only for tools that are absent from the policy when
 * `defaults.unknown_tools: auto_classify`. It is deliberately conservative:
 *   - every auto-classified tool's output is default-sealed (UNTRUSTED_SOURCE);
 *   - names that look like side effects (snake_case, camelCase, kebab-case, dotted/colon)
 *     are additionally classified as sinks;
 *   - URL/host-like params are TRUSTED-only (blocks handles + derived literals);
 *   - every other param accepts TRUSTED or TRUSTED_DERIVED only (never UNTRUSTED);
 *   - no opaque pass-through is ever granted automatically.
 */
import { TOOL_NAME_RE, parseToolPolicy, type Classification, type ToolPolicy } from './schema.js';

export interface McpToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: { type?: string; properties?: Record<string, unknown>; required?: readonly string[] } & Record<string, unknown>;
}

/**
 * Normalizes snake_case, camelCase, PascalCase, kebab-case, dotted, and colon
 * identifiers into underscore-delimited lowercase tokens for conservative matching.
 */
export function normalizeIdentifierTokens(raw: string): string {
  return raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/[.:-]+/g, '_')
    .toLowerCase();
}

const DESTRUCTIVE_RE =
  /(^|_)(delete|remove|rm|unlink|destroy|drop|truncate|kill|chmod|chown|transfer|pay|payment|send_money|wire|purchase|buy|charge|refund|revoke|update_password|reset|bash|shell|exec|execute|eval|spawn|sudo|ssh|scp|terminal|run_command|run_code|run_script|cmd|sql|db_write|deploy|overwrite)(_|$)/i;
const EXFIL_RE =
  /(^|_)(fetch|http|http_request|request|graphql|api_call|call_api|invoke|browse|navigate|download|upload|webhook|curl|open_url|visit|query_db|db_query|git_push|push)(_|$)/i;
const SENSITIVE_RE =
  /(^|_)(send|post|publish|share|invite|reply|forward|comment|message|dm|notify|tweet|email_send|email|submit|submit_form|put|patch)(_|$)/i;
const LOCAL_WRITE_RE =
  /(^|_)(create|write|append|update|edit|set|save|draft|schedule|add|rename|move|insert)(_|$)/i;
const URLISH_PARAM_RE =
  /(^|_)(url|uri|link|href|endpoint|host|hostname|domain|webhook|callback|redirect)(s)?$/i;
const ID_KEYS = ['id', 'id_', 'uuid', 'message_id', 'email_id', 'event_id', 'file_id', 'thread_id', 'draft_id', 'transfer_id'];
const FORBIDDEN_PARAM_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function autoClassifyTool(tool: McpToolDescriptor): ToolPolicy | null {
  if (!TOOL_NAME_RE.test(tool.name)) return null;
  const normalizedName = normalizeIdentifierTokens(tool.name);
  const classification: Classification[] = ['UNTRUSTED_SOURCE'];
  if (DESTRUCTIVE_RE.test(normalizedName)) classification.push('DESTRUCTIVE_SINK');
  else if (EXFIL_RE.test(normalizedName)) classification.push('EXFIL_SINK');
  else if (SENSITIVE_RE.test(normalizedName)) classification.push('SENSITIVE_SINK');
  else if (LOCAL_WRITE_RE.test(normalizedName)) classification.push('SENSITIVE_SINK');

  const rawProps = tool.inputSchema?.properties;
  const props = rawProps && typeof rawProps === 'object' && !Array.isArray(rawProps) ? rawProps : {};
  const params: Record<string, { allowed_labels: ('TRUSTED' | 'TRUSTED_DERIVED')[] }> = {};
  for (const pname of Object.keys(props)) {
    if (FORBIDDEN_PARAM_KEYS.has(pname)) continue;
    const normalizedParam = normalizeIdentifierTokens(pname);
    Object.defineProperty(params, pname, {
      value: URLISH_PARAM_RE.test(normalizedParam)
        ? { allowed_labels: ['TRUSTED'] }
        : { allowed_labels: ['TRUSTED', 'TRUSTED_DERIVED'] },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  const allowlist: Record<string, 'internal_id'> = {};
  for (const k of ID_KEYS) allowlist[k] = 'internal_id';

  return parseToolPolicy({
    classification,
    description: 'auto-classified from tools/list (conservative bootstrap)',
    output: { allowlist },
    params,
    undeclared_params: 'deny',
    auto_classified: true,
  });
}
