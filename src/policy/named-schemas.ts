/**
 * Kernel-hardcoded named schemas (zero arbitrary Planner regexes).
 *
 * Used by:
 *  - Level 1 `cap_extract` to deterministically re-validate QLLM output.
 *  - Policy param `schema:` constraints evaluated on dereferenced sink args.
 *  - Default-seal structural allowlist types.
 */
import { z } from 'zod';

export const NAMED_SCHEMAS = [
  'iso_date',
  'iso_datetime',
  'number',
  'boolean',
  'iban',
  'email_address',
  'uuid',
  'alphanum_code',
  'enum',
] as const;
export type NamedSchema = (typeof NAMED_SCHEMAS)[number];

export const MAX_ENUM_VALUES = 16;
export const ENUM_VALUE_RE = /^[A-Za-z0-9_.:/-]{1,32}$/;
export const FIELD_HINT_RE = /^[A-Za-z0-9_ -]{1,48}$/;

export const ISO_DATE_RE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
export const ISO_DATETIME_RE =
  /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[T ]([01]\d|2[0-3]):[0-5]\d(:[0-5]\d(\.\d{1,9})?)?(Z|[+-]([01]\d|2[0-3]):?[0-5]\d)?$/;
export const INTERNAL_ID_RE = /^[A-Za-z0-9_-]{1,36}$/;
export const BARE_EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
export const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
export const ALPHANUM_CODE_RE = /^[A-Za-z0-9_-]{1,32}$/;
export const IBAN_SHAPE_RE = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/;
export const NUMBER_STRING_RE = /^-?\d{1,15}(\.\d{1,6})?$/;

export function isNamedSchema(s: unknown): s is NamedSchema {
  return typeof s === 'string' && (NAMED_SCHEMAS as readonly string[]).includes(s);
}

/** Validates that a date string is a real calendar date (e.g. rejects 2026-02-31). */
function isRealDate(s: string): boolean {
  const [y, m, d] = s.slice(0, 10).split('-').map(Number) as [number, number, number];
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

/** ISO 13616 mod-97 checksum. */
export function ibanChecksumOk(ibanRaw: string): boolean {
  const iban = ibanRaw.replace(/\s+/g, '').toUpperCase();
  if (!IBAN_SHAPE_RE.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const digits = code >= 65 && code <= 90 ? String(code - 55) : ch;
    for (const dch of digits) {
      remainder = (remainder * 10 + (dch.charCodeAt(0) - 48)) % 97;
    }
  }
  return remainder === 1;
}

export function normalizeIban(s: string): string {
  return s.replace(/\s+/g, '').toUpperCase();
}

const isoDate = z.string().regex(ISO_DATE_RE).refine(isRealDate);
const isoDatetime = z.string().regex(ISO_DATETIME_RE).refine(isRealDate);
const numberish = z.union([
  z.number().finite().min(-999_999_999_999_999).max(999_999_999_999_999),
  z
    .string()
    .regex(NUMBER_STRING_RE)
    .transform((s) => Number(s)),
]);
const booleanish = z.boolean();
const iban = z
  .string()
  .transform(normalizeIban)
  .refine((s) => ibanChecksumOk(s));
const emailAddress = z.string().max(254).regex(BARE_EMAIL_RE);
const uuid = z.string().regex(UUID_RE);
const alphanum = z.string().regex(ALPHANUM_CODE_RE);

export function enumValuesValid(values: unknown): values is string[] {
  return (
    Array.isArray(values) &&
    values.length >= 1 &&
    values.length <= MAX_ENUM_VALUES &&
    values.every((v) => typeof v === 'string' && ENUM_VALUE_RE.test(v)) &&
    new Set(values).size === values.length
  );
}

/** Returns the Zod validator for a kernel named schema. */
export function zodForSchema(schema: NamedSchema, enumValues?: readonly string[]): z.ZodTypeAny {
  switch (schema) {
    case 'iso_date':
      return isoDate;
    case 'iso_datetime':
      return isoDatetime;
    case 'number':
      return numberish;
    case 'boolean':
      return booleanish;
    case 'iban':
      return iban;
    case 'email_address':
      return emailAddress;
    case 'uuid':
      return uuid;
    case 'alphanum_code':
      return alphanum;
    case 'enum': {
      if (!enumValuesValid(enumValues)) {
        return z.never();
      }
      return z.enum(enumValues as [string, ...string[]]);
    }
  }
}

/** Validates a value against a named schema. Returns the normalized value or undefined. */
export function validateNamed(
  schema: NamedSchema,
  value: unknown,
  enumValues?: readonly string[],
): { ok: true; value: string | number | boolean } | { ok: false } {
  const r = zodForSchema(schema, enumValues).safeParse(value);
  if (!r.success) return { ok: false };
  return { ok: true, value: r.data as string | number | boolean };
}

/** Human (and QLLM) readable description of each schema. */
export const SCHEMA_DESCRIPTIONS: Record<NamedSchema, string> = {
  iso_date: 'A calendar date formatted YYYY-MM-DD.',
  iso_datetime: 'A date and time formatted ISO-8601, e.g. 2026-11-24T10:30:00Z.',
  number: 'A single numeric value (JSON number, no units or currency symbols).',
  boolean: 'A JSON boolean true or false.',
  iban: 'An International Bank Account Number (no spaces).',
  email_address: 'A single bare email address like name@example.com (no display name).',
  uuid: 'A RFC-4122 UUID.',
  alphanum_code: 'A short code / identifier of 1-32 characters from [A-Za-z0-9_-].',
  enum: 'Exactly one of the allowed enum values listed.',
};
