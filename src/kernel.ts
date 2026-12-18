/**
 * KernelSession: one per agent session. Owns the ephemeral HMAC key, the
 * Capability Vault, the Ed25519 Flow DAG, the policy view and the QLLM.
 * Shared by the MCP proxy (all aggregated servers) and the HTTP bridge.
 */
import crypto from 'node:crypto';
import { HandleAuthority } from './crypto/handles.js';
import { FlowDag, type DagEdge } from './crypto/audit.js';
import { capExtract, capSummarize, renderDisplay, type LadderContext, type LadderResult, type ExtractSuccess, type SummarizeSuccess } from './declassify/ladder.js';
import { createQuarantinedLLM, type QuarantinedLLM } from './declassify/quarantined-llm.js';
import { capError, type CapError } from './errors.js';
import { autoClassifyTool, type McpToolDescriptor } from './policy/auto-classify.js';
import { defaultSeal, evaluateCall, isSealedSource } from './policy/lattice.js';
import { TOOL_NAME_RE, blocksDerivedLiterals, parseToolPolicy, type Policy, type ToolPolicy } from './policy/schema.js';
import { VIRTUAL_TOOL_NAMES } from './proxy/planner-prompt.js';
import { CapabilityVault } from './vault/capability-vault.js';
import {
  collectParamStrings,
  extractWatchTokens,
  findMatchingWatchSource,
  type WatchSourceRecord,
} from './watch/report.js';

export type KernelMode = 'enforce' | 'watch-only';

export interface KernelSessionOptions {
  policy: Policy;
  mode?: KernelMode;
  auditLogPath?: string;
  qllm?: QuarantinedLLM;
  /** Testing only: inject a fixed 32-byte key. Production always uses crypto.randomBytes(32). */
  sessionKey?: Buffer;
  sessionId?: string;
}

export type BeforeCallResult =
  | { allowed: true; callId: string; args: Record<string, unknown> }
  | { allowed: false; callId: string; error: CapError };

export type ToolBackend = (tool: string, args: Record<string, unknown>) => Promise<unknown>;

const SAFE_DAG_PARAM_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const SAFE_DAG_CALL_ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;

function scrubDagTool(tool: string): string {
  return typeof tool === 'string' && TOOL_NAME_RE.test(tool) ? tool : '[invalid]';
}

function scrubDagParam(param: string): string {
  return typeof param === 'string' && SAFE_DAG_PARAM_RE.test(param) ? param : '[param]';
}

function scrubDagCallId(callId: string): string {
  return typeof callId === 'string' && SAFE_DAG_CALL_ID_RE.test(callId) ? callId : '[call]';
}

/** Fallback for tools without a policy entry when sealing outputs: seal everything. */
const SEAL_ALL: ToolPolicy = parseToolPolicy({ classification: 'UNTRUSTED_SOURCE' });

export class KernelSession implements LadderContext {
  readonly id: string;
  readonly mode: KernelMode;
  readonly policy: Policy;
  readonly vault: CapabilityVault;
  readonly dag: FlowDag;
  readonly qllm: QuarantinedLLM;
  readonly #tools = new Map<string, ToolPolicy>();
  readonly #watchSources: WatchSourceRecord[] = [];
  #callSeq = 0;

  constructor(opts: KernelSessionOptions) {
    this.id = opts.sessionId ?? crypto.randomUUID();
    this.mode = opts.mode ?? 'enforce';
    this.policy = opts.policy;
    this.vault = new CapabilityVault(new HandleAuthority(opts.sessionKey));
    this.dag = new FlowDag({ sessionId: this.id, ...(opts.auditLogPath ? { auditLogPath: opts.auditLogPath } : {}) });
    this.qllm = opts.qllm ?? createQuarantinedLLM();
    for (const [name, tp] of Object.entries(opts.policy.tools)) this.#tools.set(name, tp);
  }

  get publicKey(): string {
    return this.dag.publicKeyB64;
  }

  /** Kernel-internal provenance set (lowercased). Never returned to the planner. */
  get derivedLiterals(): ReadonlySet<string> {
    return this.vault.derivedLiterals();
  }

  toolPolicy(name: string): ToolPolicy | undefined {
    return this.#tools.get(name);
  }

  isVirtualTool(name: string): boolean {
    return VIRTUAL_TOOL_NAMES.has(name);
  }

  /**
   * Registers tools discovered via `tools/list`. Tools absent from the policy are
   * auto-classified only when `defaults.unknown_tools: auto_classify`; otherwise
   * they are hidden from the planner. Non-conforming names are always rejected.
   */
  registerDiscoveredTools(tools: readonly McpToolDescriptor[]): { exposed: string[]; hidden: string[] } {
    const exposed: string[] = [];
    const hidden: string[] = [];
    for (const t of tools) {
      if (!t || typeof t.name !== 'string' || !TOOL_NAME_RE.test(t.name) || this.isVirtualTool(t.name)) {
        hidden.push(String(t?.name ?? ''));
        continue;
      }
      if (this.#tools.has(t.name)) {
        exposed.push(t.name);
        continue;
      }
      if (this.policy.defaults.unknown_tools === 'auto_classify' || this.mode === 'watch-only') {
        const tp = autoClassifyTool(t);
        if (tp) {
          this.#tools.set(t.name, tp);
          exposed.push(t.name);
          if (this.mode === 'watch-only') {
            this.dag.append({
              type: 'watch_finding',
              tool: t.name,
              severity: 'low',
              code: 'CAP_WATCH_UNCLASSIFIED_TOOL',
              note: 'auto_classified_in_watch_mode',
            });
          }
          continue;
        }
        if (this.mode === 'watch-only') {
          exposed.push(t.name);
          this.dag.append({
            type: 'watch_finding',
            tool: t.name,
            severity: 'low',
            code: 'CAP_WATCH_UNCLASSIFIED_TOOL',
            note: 'not_in_policy',
          });
          continue;
        }
      }
      hidden.push(t.name);
    }
    return { exposed, hidden };
  }

  #nextCallId(): string {
    return `c${++this.#callSeq}`;
  }

  /** Recursive argument guard + lattice evaluation + Level-0 dereference. */
  beforeCall(tool: string, args: unknown): BeforeCallResult {
    const callId = this.#nextCallId();
    if (this.mode === 'watch-only') {
      return this.#beforeCallWatchOnly(tool, callId, args);
    }
    const blocked = (e: CapError, edges: DagEdge[] = [], param?: string): BeforeCallResult => {
      const safeParam = param !== undefined ? scrubDagParam(param) : undefined;
      const entry = this.dag.append({
        type: 'call_blocked',
        tool: scrubDagTool(tool),
        call_id: callId,
        code: e.code,
        level: 3,
        ...(safeParam ? { param: safeParam } : {}),
        ...(e.label ? { label: e.label } : {}),
        handles: (e.provenance ?? []).map((p) => p.handle_id),
        edges,
      });
      return { allowed: false, callId, error: capError({ ...e, dag_seq: entry.seq }) };
    };
    if (typeof tool !== 'string' || !TOOL_NAME_RE.test(tool)) {
      return blocked({ code: 'CAP_BAD_REQUEST', reason: 'invalid tool name' });
    }
    if (this.isVirtualTool(tool)) {
      return blocked({ code: 'CAP_BAD_REQUEST', tool, reason: 'virtual tools are executed by the kernel' });
    }
    const tp = this.#tools.get(tool);
    if (!tp) return blocked({ code: 'CAP_UNKNOWN_TOOL', tool, reason: 'tool not in policy' });

    const decision = evaluateCall(tool, tp, args, this.vault);
    if (!decision.allowed) {
      const safeBlockedParam = decision.blockedParam !== undefined ? scrubDagParam(decision.blockedParam) : '*';
      const sink = `sink:${tool}.${safeBlockedParam}`;
      const edges: DagEdge[] = decision.blockedRefs.flatMap((r) => {
        const meta = this.vault.meta(r.handle_id);
        return [
          { from: `tool:${r.source_tool}#${meta?.callId ?? '?'}`, to: `cap:${r.handle_id}` },
          { from: `cap:${r.handle_id}`, to: `${sink}(blocked)` },
        ];
      });
      return blocked(decision.error, edges, decision.blockedParam);
    }
    const edges: DagEdge[] = [];
    const handles: string[] = [];
    let level0 = false;
    for (const flow of decision.flows) {
      for (const r of flow.refs) {
        handles.push(r.id);
        edges.push({ from: `cap:${r.id}`, to: `sink:${tool}.${flow.param}` });
        if (r.label === 'UNTRUSTED') level0 = true;
      }
    }
    this.dag.append({
      type: 'call_allowed',
      tool,
      call_id: callId,
      handles,
      edges,
      ...(level0 ? { level: 0 } : {}),
    });
    return { allowed: true, callId, args: decision.args };
  }

  #beforeCallWatchOnly(tool: string, callId: string, args: unknown): BeforeCallResult {
    const passArgs: Record<string, unknown> =
      args && typeof args === 'object' && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
    const safeTool = typeof tool === 'string' && TOOL_NAME_RE.test(tool) ? tool : '[invalid]';
    const tp = typeof tool === 'string' ? this.#tools.get(tool) : undefined;

    if (!tp) {
      this.dag.append({
        type: 'watch_finding',
        tool: safeTool,
        call_id: callId,
        severity: 'low',
        code: 'CAP_WATCH_UNCLASSIFIED_TOOL',
        note: 'watch_only',
      });
    } else if (this.#watchSources.length > 0) {
      const isRiskySink = tp.classification.some(
        (c) => c === 'EXFIL_SINK' || c === 'SENSITIVE_SINK' || c === 'DESTRUCTIVE_SINK',
      );
      let matchedValue = false;

      for (const [param, val] of Object.entries(passArgs)) {
        const pp = Object.hasOwn(tp.params, param) ? tp.params[param] : undefined;
        const checksParam = isRiskySink || (pp !== undefined && blocksDerivedLiterals(pp));
        if (!checksParam) continue;
        const strings = collectParamStrings(val);
        if (strings.length === 0) continue;
        const matchedSource = findMatchingWatchSource(strings, this.#watchSources);
        if (matchedSource) {
          matchedValue = true;
          const safeParam = scrubDagParam(param);
          this.dag.append({
            type: 'watch_finding',
            tool: safeTool,
            source_tool: matchedSource.tool,
            call_id: callId,
            param: safeParam,
            severity: 'high',
            code: 'CAP_WATCH_UNTRUSTED_VALUE_TO_SINK',
            edges: [{ from: `tool:${matchedSource.tool}#${matchedSource.callId}`, to: `sink:${safeTool}.${safeParam}(watch)` }],
            note: 'watch_only',
          });
        }
      }

      if (!matchedValue && isRiskySink) {
        const lastSource = this.#watchSources[this.#watchSources.length - 1]!;
        this.dag.append({
          type: 'watch_finding',
          tool: safeTool,
          source_tool: lastSource.tool,
          call_id: callId,
          severity: 'medium',
          code: 'CAP_WATCH_POST_UNTRUSTED_SINK',
          edges: [{ from: `tool:${lastSource.tool}#${lastSource.callId}`, to: `sink:${safeTool}.*(watch)` }],
          note: 'watch_only',
        });
      }
    }

    this.dag.append({
      type: 'call_allowed',
      tool: safeTool,
      call_id: callId,
      note: 'watch_only',
    });
    return { allowed: true, callId, args: passArgs };
  }

  /** Default-seal rule on the tool output (spec §3). */
  afterCall(tool: string, callId: string, result: unknown): unknown {
    const safeTool = scrubDagTool(tool);
    const safeCallId = scrubDagCallId(callId);
    const tp = this.#tools.get(tool) ?? SEAL_ALL;
    if (this.mode === 'watch-only') {
      if (isSealedSource(tp)) {
        const tokens = extractWatchTokens(result);
        this.#watchSources.push({ tool: safeTool, callId: safeCallId, tokens });
        this.dag.append({
          type: 'ingest',
          tool: safeTool,
          call_id: safeCallId,
          label: 'UNTRUSTED',
          note: 'watch_only',
        });
      }
      return result;
    }
    const sealed = defaultSeal(result, tp, this.vault, { sourceTool: safeTool, callId: safeCallId });
    if (sealed.minted.length > 0 || sealed.unsealed > 0) {
      this.dag.append({
        type: 'ingest',
        tool: safeTool,
        call_id: safeCallId,
        label: 'UNTRUSTED',
        handles: sealed.minted,
        edges: sealed.minted.map((id) => ({ from: `tool:${safeTool}#${safeCallId}`, to: `cap:${id}` })),
      });
    }
    return sealed.value;
  }

  /** Seals free-form upstream error text so it never reaches the planner raw. */
  sealUpstreamText(tool: string, callId: string, text: string): string {
    const safeTool = scrubDagTool(tool);
    const safeCallId = scrubDagCallId(callId);
    const h = this.vault.seal(text, 'UNTRUSTED', { sourceTool: safeTool, callId: safeCallId });
    this.dag.append({ type: 'ingest', tool: safeTool, call_id: safeCallId, label: 'UNTRUSTED', handles: [h.slice(5, 13)], note: 'upstream_error' });
    return h;
  }

  capExtract(input: unknown): Promise<LadderResult<ExtractSuccess>> {
    return capExtract(this, input);
  }

  capSummarize(input: unknown): Promise<LadderResult<SummarizeSuccess>> {
    return capSummarize(this, input);
  }

  /** Final-turn display dereference on a user-facing copy of the final message. */
  renderDisplay(finalText: string): string {
    return renderDisplay(this, finalText);
  }

  /**
   * Full in-process tool boundary: virtual tools, guard, backend call, seal.
   * Returns what the planner is allowed to see.
   */
  async callTool(tool: string, args: unknown, backend: ToolBackend): Promise<unknown> {
    if (tool === 'cap_extract') {
      const r = await this.capExtract(args);
      return r.ok ? r.result : { error: r.error };
    }
    if (tool === 'cap_summarize') {
      const r = await this.capSummarize(args);
      return r.ok ? r.result : { error: r.error };
    }
    const before = this.beforeCall(tool, args);
    if (!before.allowed) return { error: before.error };
    let result: unknown;
    try {
      result = await backend(tool, before.args);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return {
        error: capError({ code: 'CAP_UPSTREAM_ERROR', tool, reason: 'upstream tool failed' }),
        message_handle: this.sealUpstreamText(tool, before.callId, msg),
      };
    }
    return this.afterCall(tool, before.callId, result);
  }
}
