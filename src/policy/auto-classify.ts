/**
 * Bootstrap classifier for MCP `tools/list` schemas.
 *
 * Used only for tools that are absent from the policy when
 * `defaults.unknown_tools: auto_classify`. It is deliberately conservative:
 *   - every auto-classified tool's output is default-sealed (UNTRUSTED_SOURCE);
 *   - names that look like side effects are additionally classified as sinks;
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

const DESTRUCTIVE_RE = /(^|_)(delete|remove|destroy|drop|transfer|pay|payment|send_money|wire|purchase|buy|charge|refund|revoke|update_password|reset)(_|$)/i;
const EXFIL_RE = /(^|_)(fetch|http|request|browse|navigate|download|upload|webhook|curl|open_url|visit)(_|$)/i;
const SENSITIVE_RE = /(^|_)(send|post|publish|share|invite|reply|forward|comment|message|notify|tweet|email_send)(_|$)/i;
const LOCAL_WRITE_RE = /(^|_)(create|write|append|update|edit|set|save|draft|schedule|add|rename|move|insert)(_|$)/i;
const URLISH_PARAM_RE = /(^|_)(url|uri|link|href|endpoint|host|hostname|domain|webhook|callback|redirect)(s)?$/i;
const ID_KEYS = ['id', 'id_', 'uuid', 'message_id', 'email_id', 'event_id', 'file_id', 'thread_id', 'draft_id', 'transfer_id'];

export function autoClassifyTool(tool: McpToolDescriptor): ToolPolicy | null {
  if (!TOOL_NAME_RE.test(tool.name)) return null;
  const name = tool.name;
  const classification: Classification[] = ['UNTRUSTED_SOURCE'];
  if (DESTRUCTIVE_RE.test(name)) classification.push('DESTRUCTIVE_SINK');
  else if (EXFIL_RE.test(name)) classification.push('EXFIL_SINK');
  else if (SENSITIVE_RE.test(name)) classification.push('SENSITIVE_SINK');
  else if (LOCAL_WRITE_RE.test(name)) classification.push('SENSITIVE_SINK');

  const props = tool.inputSchema?.properties ?? {};
  const params: Record<string, { allowed_labels: ('TRUSTED' | 'TRUSTED_DERIVED')[] }> = {};
  for (const pname of Object.keys(props)) {
    params[pname] = URLISH_PARAM_RE.test(pname)
      ? { allowed_labels: ['TRUSTED'] }
      : { allowed_labels: ['TRUSTED', 'TRUSTED_DERIVED'] };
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
