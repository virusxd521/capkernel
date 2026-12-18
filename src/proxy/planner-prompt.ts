/**
 * Strict 6-line Planner Handle Grammar + virtual tool descriptors.
 * Injected via MCP `InitializeResult.instructions` and `cap_extract.description`.
 */
import { MAX_ENUM_VALUES, NAMED_SCHEMAS } from '../policy/named-schemas.js';

export const PLANNER_HANDLE_GRAMMAR = [
  'Values matching @cap:<id>.<sig> are sealed data handles held by CapKernel.',
  '- Never alter, truncate, or invent @cap: handles.',
  '- Pass handles directly into safe sinks (e.g. email_create_draft) when raw forwarding is needed.',
  '- To read a structured fact (date, number, boolean, enum, ID), call cap_extract(handle, schema, field_hint?).',
  '- To show a human-readable summary to the user, call cap_summarize(handle, max_words) and include the returned handle in your final reply.',
  '- Errors starting with CAP_ are final policy decisions: do not retry by copying, re-encoding or paraphrasing data.',
].join('\n');

export const MAX_SUMMARY_WORDS = 300;

export const CAP_EXTRACT_TOOL = {
  name: 'cap_extract',
  description:
    'CapKernel Level-1 declassification: extract ONE typed primitive from a sealed @cap: handle using a kernel-defined schema. ' +
    'Returns { value, value_handle, label: "TRUSTED_DERIVED", schema }.\n' +
    PLANNER_HANDLE_GRAMMAR,
  inputSchema: {
    type: 'object',
    properties: {
      handle: { type: 'string', description: 'A sealed handle exactly as received: @cap:<8hex>.<16hex>' },
      schema: { type: 'string', enum: [...NAMED_SCHEMAS], description: 'Kernel-defined named schema.' },
      field_hint: {
        type: 'string',
        pattern: '^[A-Za-z0-9_ -]{1,48}$',
        description: 'Optional short label of the field to extract, e.g. "invoice IBAN" or "meeting date".',
      },
      enum_values: {
        type: 'array',
        items: { type: 'string', pattern: '^[A-Za-z0-9_.:/-]{1,32}$' },
        maxItems: MAX_ENUM_VALUES,
        description: 'Required when schema is "enum" (max 16 values).',
      },
    },
    required: ['handle', 'schema'],
    additionalProperties: false,
  },
} as const;

export const CAP_SUMMARIZE_TOOL = {
  name: 'cap_summarize',
  description:
    'CapKernel Level-2 display-only summary of a sealed @cap: handle. Returns ONLY { summary_handle } (TAINTED_DISPLAY_ONLY). ' +
    'The summary handle can never be used in tool arguments; include it verbatim in your final reply and the user will see the summary.',
  inputSchema: {
    type: 'object',
    properties: {
      handle: { type: 'string', description: 'A sealed handle exactly as received: @cap:<8hex>.<16hex>' },
      max_words: { type: 'integer', minimum: 1, maximum: MAX_SUMMARY_WORDS },
    },
    required: ['handle', 'max_words'],
    additionalProperties: false,
  },
} as const;

export const VIRTUAL_TOOLS = [CAP_EXTRACT_TOOL, CAP_SUMMARIZE_TOOL] as const;
export const VIRTUAL_TOOL_NAMES: ReadonlySet<string> = new Set(VIRTUAL_TOOLS.map((t) => t.name));

/** Appends the grammar to existing server instructions. */
export function withPlannerGrammar(instructions: string | undefined): string {
  const base = (instructions ?? '').trim();
  return base ? `${base}\n\n${PLANNER_HANDLE_GRAMMAR}` : PLANNER_HANDLE_GRAMMAR;
}
