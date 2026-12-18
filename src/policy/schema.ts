/**
 * Zod schema for CapKernel policy YAML.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { z } from 'zod';
import { ENUM_VALUE_RE, MAX_ENUM_VALUES, NAMED_SCHEMAS } from './named-schemas.js';

export const TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/;

export const ClassificationZ = z.enum([
  'UNTRUSTED_SOURCE',
  'TRUSTED_SOURCE',
  'EXFIL_SINK',
  'SAFE_LOCAL_SINK',
  'SENSITIVE_SINK',
  'DESTRUCTIVE_SINK',
]);
export type Classification = z.infer<typeof ClassificationZ>;

/**
 * Labels a policy may allow on a parameter. UNTRUSTED is only reachable through
 * `opaque_passthrough: true`; TAINTED_DISPLAY_ONLY can never be allowed.
 */
export const AllowedLabelZ = z.enum(['TRUSTED', 'TRUSTED_DERIVED']);

export const StructuralTypeZ = z.union([
  z.enum(['number', 'boolean', 'iso_date', 'iso_datetime', 'internal_id', 'bare_email']),
  z
    .object({
      enum: z.array(z.string().regex(ENUM_VALUE_RE)).min(1).max(MAX_ENUM_VALUES),
    })
    .strict(),
]);
export type StructuralType = z.infer<typeof StructuralTypeZ>;

export const ParamPolicyZ = z
  .object({
    allowed_labels: z
      .array(AllowedLabelZ)
      .min(1)
      .max(2)
      .refine((arr) => new Set(arr).size === arr.length, 'allowed_labels must not contain duplicates')
      .default(['TRUSTED', 'TRUSTED_DERIVED']),
    opaque_passthrough: z.boolean().default(false),
    /** Defaults to true when allowed_labels is exactly [TRUSTED]. */
    block_derived_literals: z.boolean().optional(),
    schema: z.enum(NAMED_SCHEMAS).optional(),
    enum_values: z.array(z.string().regex(ENUM_VALUE_RE)).min(1).max(MAX_ENUM_VALUES).optional(),
    description: z.string().optional(),
  })
  .strict();
export type ParamPolicy = z.infer<typeof ParamPolicyZ>;

export const ToolPolicyZ = z
  .object({
    classification: z
      .union([ClassificationZ, z.array(ClassificationZ).min(1)])
      .transform((c) => (Array.isArray(c) ? c : [c])),
    description: z.string().optional(),
    output: z
      .object({
        /** Structural fields (matched by key name, any depth) left unsealed if they pass strict regexes. */
        allowlist: z.record(z.string(), StructuralTypeZ).default({}),
      })
      .strict()
      .default({}),
    params: z.record(z.string(), ParamPolicyZ).default({}),
    /** What to do with params not declared above. */
    undeclared_params: z.enum(['deny', 'trusted_only', 'trusted_or_derived']).default('deny'),
    /** Set by auto-classify for tools discovered via tools/list and absent from the policy. */
    auto_classified: z.boolean().optional(),
  })
  .strict();
export type ToolPolicy = z.infer<typeof ToolPolicyZ>;
export type ToolPolicyInput = z.input<typeof ToolPolicyZ>;

export const ServerZ = z
  .object({
    command: z.string().min(1),
    args: z.array(z.string()).default([]),
    env: z.record(z.string(), z.string()).optional(),
    /** Resolved relative to the policy file's directory. */
    cwd: z.string().optional(),
  })
  .strict();
export type ServerConfig = z.infer<typeof ServerZ>;

export const PolicyZ = z
  .object({
    version: z.literal(1),
    name: z.string().optional(),
    description: z.string().optional(),
    defaults: z
      .object({
        unknown_tools: z.enum(['deny', 'auto_classify']).default('deny'),
      })
      .strict()
      .default({}),
    servers: z.record(z.string(), ServerZ).optional(),
    tools: z.record(z.string(), ToolPolicyZ),
  })
  .strict()
  .superRefine((policy, ctx) => {
    for (const [name, tool] of Object.entries(policy.tools)) {
      if (!TOOL_NAME_RE.test(name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['tools', name],
          message: 'tool names must match ^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$',
        });
      }
      if (name === 'cap_extract' || name === 'cap_summarize') {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['tools', name], message: 'cap_* names are reserved for kernel virtual tools' });
      }
      const riskySink = tool.classification.some((c) => c === 'EXFIL_SINK' || c === 'SENSITIVE_SINK' || c === 'DESTRUCTIVE_SINK');
      for (const [pname, p] of Object.entries(tool.params)) {
        if (p.opaque_passthrough && (riskySink || !tool.classification.includes('SAFE_LOCAL_SINK'))) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['tools', name, 'params', pname],
            message: 'opaque_passthrough is only permitted on SAFE_LOCAL_SINK tools that are not exfil/sensitive/destructive sinks',
          });
        }
        if (p.opaque_passthrough && (!p.allowed_labels.includes('TRUSTED_DERIVED') || p.block_derived_literals === true)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['tools', name, 'params', pname],
            message: 'opaque_passthrough requires TRUSTED_DERIVED in allowed_labels and cannot set block_derived_literals: true',
          });
        }
        if (p.schema === 'enum' && !p.enum_values) {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['tools', name, 'params', pname], message: 'schema enum requires enum_values' });
        }
      }
    }
  });
export type Policy = z.infer<typeof PolicyZ> & { sourcePath?: string; baseDir?: string };

export function parsePolicy(raw: unknown, sourcePath?: string): Policy {
  const parsed = PolicyZ.safeParse(raw);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`CAP_POLICY_INVALID: ${issues}`);
  }
  const policy: Policy = parsed.data;
  if (sourcePath) {
    policy.sourcePath = path.resolve(sourcePath);
    policy.baseDir = path.dirname(policy.sourcePath);
  }
  return policy;
}

export function loadPolicy(file: string): Policy {
  const text = readFileSync(file, 'utf8');
  const raw = yaml.load(text, { schema: yaml.CORE_SCHEMA });
  return parsePolicy(raw, file);
}

export function parseToolPolicy(raw: ToolPolicyInput): ToolPolicy {
  return ToolPolicyZ.parse(raw);
}

export function isTrustedOnly(p: ParamPolicy): boolean {
  return p.allowed_labels.length > 0 && p.allowed_labels.every((l) => l === 'TRUSTED') && !p.opaque_passthrough;
}

export function blocksDerivedLiterals(p: ParamPolicy): boolean {
  return p.block_derived_literals ?? isTrustedOnly(p);
}
