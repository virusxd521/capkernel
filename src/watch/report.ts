/**
 * Watch-only (shadow) mode helpers and Risk Report generator (`src/watch/report.ts`).
 *
 * In watch-only mode, CapKernel never blocks a tool call and never rewrites tool
 * outputs into `@cap:` handles. Instead, it records untrusted sources, detects
 * risky untrusted-to-sink flows, logs signed `watch_finding` entries to the
 * Flow DAG (with zero raw untrusted bytes), and renders a Markdown or JSON
 * Risk Report from the audit log.
 */
import { readFileSync } from 'node:fs';
import type { DagEntry } from '../crypto/audit.js';

export type WatchSeverity = 'high' | 'medium' | 'low';

export interface WatchSourceRecord {
  tool: string;
  callId: string;
  tokens: Set<string>;
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
const ACCOUNT_ID_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{8,30}\b/g;
const MAX_WATCH_DEPTH = 32;
const MAX_TOKENS_PER_CALL = 256;

/**
 * Extracts normalized indicator tokens (emails, URLs, account IDs, and
 * non-trivial string values) from an untrusted tool output so watch-only mode
 * can detect when untrusted data flows into a sink parameter.
 */
export function extractWatchTokens(value: unknown): Set<string> {
  const tokens = new Set<string>();
  const add = (raw: string): void => {
    if (tokens.size >= MAX_TOKENS_PER_CALL) return;
    const norm = raw.trim().toLowerCase();
    if (norm.length >= 6) tokens.add(norm);
  };

  const walk = (v: unknown, depth: number): void => {
    if (depth > MAX_WATCH_DEPTH || tokens.size >= MAX_TOKENS_PER_CALL || v === null || v === undefined) return;
    if (typeof v === 'string') {
      for (const m of v.matchAll(EMAIL_RE)) add(m[0]);
      for (const m of v.matchAll(URL_RE)) add(m[0]);
      for (const m of v.matchAll(ACCOUNT_ID_RE)) add(m[0]);
      const trimmed = v.trim();
      if (trimmed.length >= 8 && trimmed.length <= 200) add(trimmed);
      return;
    }
    if (Array.isArray(v)) {
      for (const item of v) walk(item, depth + 1);
      return;
    }
    if (typeof v === 'object') {
      for (const child of Object.values(v as Record<string, unknown>)) walk(child, depth + 1);
    }
  };

  walk(value, 0);
  return tokens;
}

/** Collects all string values inside a parameter argument for token matching. */
export function collectParamStrings(value: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, depth: number): void => {
    if (depth > MAX_WATCH_DEPTH || v === null || v === undefined) return;
    if (typeof v === 'string') {
      if (v.trim().length > 0) out.push(v.toLowerCase());
      return;
    }
    if (Array.isArray(v)) {
      for (const item of v) walk(item, depth + 1);
      return;
    }
    if (typeof v === 'object') {
      for (const child of Object.values(v as Record<string, unknown>)) walk(child, depth + 1);
    }
  };
  walk(value, 0);
  return out;
}

/** Returns the first watch source whose extracted token appears in `strings`. */
export function findMatchingWatchSource(
  strings: readonly string[],
  sources: readonly WatchSourceRecord[],
): WatchSourceRecord | undefined {
  for (let i = sources.length - 1; i >= 0; i--) {
    const src = sources[i]!;
    for (const s of strings) {
      for (const tok of src.tokens) {
        if (s.includes(tok)) return src;
      }
    }
  }
  return undefined;
}

// ------------------------------------------------------------------ risk report

export interface RiskFlowSummary {
  severity: WatchSeverity;
  code: string;
  sourceTool: string;
  sinkTool: string;
  param: string;
  count: number;
}

export interface RiskReport {
  generatedAt: string;
  sessions: number;
  totalCalls: number;
  untrustedReads: number;
  blockedCalls: number;
  findingsTotal: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  flows: RiskFlowSummary[];
  recommendedEnforceTools: string[];
}

const SEVERITY_ORDER: Record<WatchSeverity, number> = { high: 0, medium: 1, low: 2 };

export function buildRiskReport(input: string | readonly DagEntry[]): RiskReport {
  const entries: DagEntry[] = [];
  if (typeof input === 'string') {
    for (const line of input.split('\n')) {
      const t = line.trim();
      if (!t) continue;
      try {
        entries.push(JSON.parse(t) as DagEntry);
      } catch {
        // skip malformed lines
      }
    }
  } else {
    entries.push(...input);
  }

  let sessions = 0;
  let totalCalls = 0;
  let untrustedReads = 0;
  let blockedCalls = 0;
  let highFindings = 0;
  let mediumFindings = 0;
  let lowFindings = 0;

  const grouped = new Map<string, RiskFlowSummary>();
  const enforceCandidates = new Map<string, number>();

  for (const e of entries) {
    if (e.type === 'session_start') {
      sessions++;
    } else if (e.type === 'ingest') {
      untrustedReads++;
    } else if (e.type === 'call_allowed') {
      totalCalls++;
    } else if (e.type === 'call_blocked') {
      totalCalls++;
      blockedCalls++;
      const sinkTool = e.tool ?? 'unknown';
      const param = e.param ?? '*';
      const sourceTool = e.source_tool ?? extractSourceFromEdges(e.edges) ?? 'untrusted_source';
      const code = e.code ?? 'CAP_POLICY_BLOCKED';
      highFindings++;
      addFlow(grouped, { severity: 'high', code, sourceTool, sinkTool, param, count: 1 });
      enforceCandidates.set(sinkTool, (enforceCandidates.get(sinkTool) ?? 0) + 2);
    } else if (e.type === 'watch_finding') {
      const severity: WatchSeverity = e.severity ?? 'medium';
      if (severity === 'high') highFindings++;
      else if (severity === 'medium') mediumFindings++;
      else lowFindings++;

      const sinkTool = e.tool ?? 'unknown';
      const param = e.param ?? '*';
      const sourceTool = e.source_tool ?? extractSourceFromEdges(e.edges) ?? 'none';
      const code = e.code ?? 'CAP_WATCH_FINDING';
      addFlow(grouped, { severity, code, sourceTool, sinkTool, param, count: 1 });
      if (severity === 'high' || severity === 'medium') {
        const weight = severity === 'high' ? 2 : 1;
        enforceCandidates.set(sinkTool, (enforceCandidates.get(sinkTool) ?? 0) + weight);
      }
    }
  }

  const flows = [...grouped.values()].sort((a, b) => {
    const s = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (s !== 0) return s;
    return b.count - a.count;
  });

  const recommendedEnforceTools = [...enforceCandidates.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([tool]) => tool);

  return {
    generatedAt: new Date().toISOString(),
    sessions,
    totalCalls,
    untrustedReads,
    blockedCalls,
    findingsTotal: highFindings + mediumFindings + lowFindings,
    highFindings,
    mediumFindings,
    lowFindings,
    flows,
    recommendedEnforceTools,
  };
}

function addFlow(map: Map<string, RiskFlowSummary>, item: RiskFlowSummary): void {
  const key = `${item.severity}|${item.code}|${item.sourceTool}|${item.sinkTool}|${item.param}`;
  const prev = map.get(key);
  if (prev) prev.count += item.count;
  else map.set(key, { ...item });
}

function extractSourceFromEdges(edges?: readonly { from: string; to: string }[]): string | undefined {
  if (!edges) return undefined;
  for (const edge of edges) {
    if (edge.from.startsWith('tool:')) {
      const raw = edge.from.slice(5);
      const hash = raw.indexOf('#');
      return hash >= 0 ? raw.slice(0, hash) : raw;
    }
  }
  return undefined;
}

export function buildRiskReportFromFile(filePath: string): RiskReport {
  return buildRiskReport(readFileSync(filePath, 'utf8'));
}

export function formatRiskReportMarkdown(report: RiskReport): string {
  const lines: string[] = [
    '# CapKernel Risk Report',
    '',
    `Generated: ${report.generatedAt}`,
    '',
    '## Summary',
    '',
    '| Metric | Count |',
    '|---|---:|',
    `| Sessions watched | ${report.sessions} |`,
    `| Tool calls observed | ${report.totalCalls} |`,
    `| Untrusted source reads | ${report.untrustedReads} |`,
    `| High-risk flows (untrusted value -> sink / blocked) | ${report.highFindings} |`,
    `| Medium-risk flows (sink called after untrusted read) | ${report.mediumFindings} |`,
    `| Low-risk findings (unclassified tools) | ${report.lowFindings} |`,
    `| Calls blocked (enforce mode) | ${report.blockedCalls} |`,
    '',
  ];

  if (report.flows.length === 0) {
    lines.push('## Risky Flows', '', 'No risky flows detected in this log.', '');
  } else {
    lines.push(
      '## Risky Flows',
      '',
      '| Severity | Source | Sink | Param | Code | Count |',
      '|---|---|---|---|---|---:|',
    );
    for (const f of report.flows) {
      lines.push(
        `| ${f.severity.toUpperCase()} | \`${f.sourceTool}\` | \`${f.sinkTool}\` | \`${f.param}\` | \`${f.code}\` | ${f.count} |`,
      );
    }
    lines.push('');
  }

  if (report.recommendedEnforceTools.length > 0) {
    lines.push(
      '## Recommended Next Step',
      '',
      `Turn on enforce mode first for: ${report.recommendedEnforceTools.map((t) => `\`${t}\``).join(', ')}.`,
      '',
    );
  }

  lines.push(
    '## Scope Note',
    '',
    'Watch-only mode blocks nothing. It flags when untrusted tool outputs reach sink tools or parameters.',
    'In enforce mode, CapKernel guarantees untrusted data cannot pick the tool or the receiver; it does not stop lying summaries or tasks that must obey untrusted text.',
    '',
  );

  return lines.join('\n');
}
