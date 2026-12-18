/**
 * Transparent MCP JSON-RPC Proxy (`src/proxy/mcp-proxy.ts`, spec §5.1).
 *
 * - Supports single-server (`capkernel proxy --policy <yaml> -- <cmd> [args...]`)
 *   AND multi-server aggregation from `policy.servers` inside one Node process
 *   sharing one `KernelSession`, ephemeral HMAC key, CapabilityVault, and
 *   Ed25519 Flow DAG.
 * - Appends the Planner Handle Grammar to `InitializeResult.instructions`.
 * - Appends virtual `cap_extract` + `cap_summarize` to `tools/list`.
 * - Enforces strict stdio hygiene: ZERO non-JSON-RPC bytes on `process.stdout`;
 *   all diagnostics go to `process.stderr` and Flow DAG entries go to `--audit-log`.
 */
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { capError } from '../errors.js';
import { KernelSession, type KernelMode } from '../kernel.js';
import type { McpToolDescriptor } from '../policy/auto-classify.js';
import type { Policy, ServerConfig } from '../policy/schema.js';
import { VIRTUAL_TOOLS, withPlannerGrammar } from './planner-prompt.js';

export interface McpProxyOptions {
  policy: Policy;
  mode?: KernelMode;
  auditLogPath?: string;
  /** Optional single-server command override (`-- <cmd> [args...]`). */
  command?: { command: string; args: string[]; cwd?: string; env?: Record<string, string> };
  session?: KernelSession;
  stdin?: Readable;
  stdout?: Writable;
}

interface UpstreamHandle {
  name: string;
  client: Client;
  transport: StdioClientTransport;
}

function logErr(msg: string): void {
  process.stderr.write(`[capkernel:proxy] ${msg}\n`);
}

const ALLOWED_INHERITED_ENV = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TZ',
  'TERM',
  'SHELL',
  'NODE_ENV',
  'MOCK_LLM',
  'SYSTEMROOT',
  'COMSPEC',
]);

function cleanEnv(extra?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v === 'string' && ALLOWED_INHERITED_ENV.has(k)) out[k] = v;
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) out[k] = v;
  }
  return out;
}

/** Redirects console stdout writers to stderr so nothing can pollute JSON-RPC stdout. */
export function lockDownStdoutHygiene(): void {
  const formatArg = (a: unknown): string => {
    if (typeof a === 'string') return a;
    try {
      return JSON.stringify(a);
    } catch {
      return String(a);
    }
  };
  const toStderr = (...args: unknown[]): void => {
    process.stderr.write(args.map(formatArg).join(' ') + '\n');
  };
  console.log = toStderr;
  console.info = toStderr;
  console.debug = toStderr;
  console.warn = toStderr;
}

export class McpProxy {
  readonly session: KernelSession;
  readonly #opts: McpProxyOptions;
  readonly #upstreams: UpstreamHandle[] = [];
  readonly #toolOwners = new Map<string, UpstreamHandle>();
  readonly #toolSchemas = new Map<string, McpToolDescriptor>();
  #server: Server | null = null;
  #serverTransport: StdioServerTransport | null = null;
  #closed = false;

  constructor(opts: McpProxyOptions) {
    this.#opts = opts;
    this.session =
      opts.session ??
      new KernelSession({
        policy: opts.policy,
        ...(opts.mode ? { mode: opts.mode } : {}),
        ...(opts.auditLogPath ? { auditLogPath: opts.auditLogPath } : {}),
      });
  }

  #resolveTargets(): Array<{ name: string; cfg: ServerConfig }> {
    if (this.#opts.command) {
      return [
        {
          name: 'default',
          cfg: {
            command: this.#opts.command.command,
            args: this.#opts.command.args,
            ...(this.#opts.command.cwd ? { cwd: this.#opts.command.cwd } : {}),
            ...(this.#opts.command.env ? { env: this.#opts.command.env } : {}),
          },
        },
      ];
    }
    const servers = this.#opts.policy.servers ?? {};
    const entries = Object.entries(servers);
    if (entries.length === 0) {
      throw new Error('CAP_PROXY_NO_SERVERS: provide `-- <cmd>` or configure `servers:` in policy YAML');
    }
    return entries.map(([name, cfg]) => ({ name, cfg }));
  }

  async connectUpstreams(): Promise<string> {
    const targets = this.#resolveTargets();
    const baseDir = this.#opts.policy.baseDir ?? process.cwd();
    const upstreamInstructions: string[] = [];

    for (const { name, cfg } of targets) {
      const cwd = cfg.cwd ? path.resolve(baseDir, cfg.cwd) : process.cwd();
      const transport = new StdioClientTransport({
        command: cfg.command,
        args: cfg.args,
        env: cleanEnv(cfg.env),
        stderr: 'inherit',
        cwd,
      });
      const client = new Client({ name: `capkernel-proxy-client-${name}`, version: '0.0.1' }, {});
      await client.connect(transport);
      this.#upstreams.push({ name, client, transport });
      const inst = client.getInstructions();
      if (inst && inst.trim().length > 0) upstreamInstructions.push(inst.trim());
      logErr(`connected upstream '${name}'`);
    }

    await this.refreshTools();
    const combined = upstreamInstructions.join('\n\n');
    return this.session.mode === 'watch-only' ? combined : withPlannerGrammar(combined);
  }

  async refreshTools(): Promise<McpToolDescriptor[]> {
    const nextOwners = new Map<string, UpstreamHandle>();
    const nextSchemas = new Map<string, McpToolDescriptor>();
    for (const up of this.#upstreams) {
      const listed = await up.client.listTools();
      const descriptors: McpToolDescriptor[] = (listed.tools ?? []).map((t) => ({
        name: t.name,
        ...(t.description ? { description: t.description } : {}),
        ...(t.inputSchema ? { inputSchema: t.inputSchema as McpToolDescriptor['inputSchema'] } : {}),
      }));
      const { exposed, hidden } = this.session.registerDiscoveredTools(descriptors);
      if (hidden.length > 0) {
        logErr(`upstream '${up.name}' tools hidden by policy: ${hidden.join(', ')}`);
      }
      const exposedSet = new Set(exposed);
      for (const d of descriptors) {
        if (!exposedSet.has(d.name)) continue;
        if (nextOwners.has(d.name)) {
          throw new Error(`CAP_PROXY_DUPLICATE_TOOL: tool '${d.name}' exposed by multiple servers`);
        }
        nextOwners.set(d.name, up);
        nextSchemas.set(d.name, d);
      }
    }
    this.#toolOwners.clear();
    this.#toolSchemas.clear();
    for (const [k, v] of nextOwners) this.#toolOwners.set(k, v);
    for (const [k, v] of nextSchemas) this.#toolSchemas.set(k, v);
    return this.session.mode === 'watch-only'
      ? [...this.#toolSchemas.values()]
      : [...this.#toolSchemas.values(), ...VIRTUAL_TOOLS];
  }

  async handleCallTool(name: string, rawArgs: unknown): Promise<{
    content: Array<{ type: 'text'; text: string }>;
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }> {
    const args = rawArgs ?? {};
    if (name === 'cap_extract') {
      const r = await this.session.capExtract(args);
      if (!r.ok) {
        return { content: [{ type: 'text', text: JSON.stringify({ error: r.error }) }], isError: true };
      }
      const structured = r.result as unknown as Record<string, unknown>;
      return { content: [{ type: 'text', text: JSON.stringify(structured) }], structuredContent: structured };
    }
    if (name === 'cap_summarize') {
      const r = await this.session.capSummarize(args);
      if (!r.ok) {
        return { content: [{ type: 'text', text: JSON.stringify({ error: r.error }) }], isError: true };
      }
      const structured = r.result as unknown as Record<string, unknown>;
      return { content: [{ type: 'text', text: JSON.stringify(structured) }], structuredContent: structured };
    }

    if (!this.#toolOwners.has(name) && this.#upstreams.length > 0) {
      await this.refreshTools();
    }
    const before = this.session.beforeCall(name, args);
    if (!before.allowed) {
      return { content: [{ type: 'text', text: JSON.stringify({ error: before.error }) }], isError: true };
    }
    const owner = this.#toolOwners.get(name);
    if (!owner) {
      const err = capError({ code: 'CAP_UNKNOWN_TOOL', tool: name, reason: 'tool not bound to any upstream server' });
      return { content: [{ type: 'text', text: JSON.stringify({ error: err }) }], isError: true };
    }

    let upstreamRes: Awaited<ReturnType<Client['callTool']>>;
    try {
      upstreamRes = await owner.client.callTool({ name, arguments: before.args });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      let handle: string | undefined;
      try {
        handle = this.session.sealUpstreamText(name, before.callId, msg);
      } catch {
        handle = undefined;
      }
      const err = capError({ code: 'CAP_UPSTREAM_ERROR', tool: name, reason: 'upstream call failed' });
      return {
        content: [{ type: 'text', text: JSON.stringify(handle ? { error: err, message_handle: handle } : { error: err }) }],
        isError: true,
      };
    }

    if (upstreamRes.isError) {
      if (this.session.mode === 'watch-only') {
        const content = Array.isArray(upstreamRes.content)
          ? upstreamRes.content
              .filter((c): c is { type: 'text'; text: string } => c?.type === 'text' && typeof c.text === 'string')
              .map((c) => ({ type: 'text' as const, text: c.text }))
          : [{ type: 'text' as const, text: JSON.stringify(upstreamRes.content ?? '') }];
        return { content, isError: true };
      }
      const rawErr = JSON.stringify(upstreamRes.content ?? '');
      let handle: string | undefined;
      try {
        handle = this.session.sealUpstreamText(name, before.callId, rawErr);
      } catch {
        handle = undefined;
      }
      const err = capError({ code: 'CAP_UPSTREAM_ERROR', tool: name, reason: 'upstream tool returned error' });
      return {
        content: [{ type: 'text', text: JSON.stringify(handle ? { error: err, message_handle: handle } : { error: err }) }],
        isError: true,
      };
    }

    const payload = extractUpstreamPayload(upstreamRes);
    let sealed: unknown;
    try {
      sealed = this.session.afterCall(name, before.callId, payload);
    } catch (e) {
      const isTooLarge = e instanceof Error && e.message === 'CAP_VAULT_ENTRY_TOO_LARGE';
      const err = capError({
        code: 'CAP_UPSTREAM_ERROR',
        tool: name,
        reason: isTooLarge ? 'upstream tool output exceeds vault size limit' : 'failed to seal upstream output',
      });
      return { content: [{ type: 'text', text: JSON.stringify({ error: err }) }], isError: true };
    }
    const structured =
      sealed && typeof sealed === 'object' && !Array.isArray(sealed) ? (sealed as Record<string, unknown>) : undefined;
    return {
      content: [{ type: 'text', text: JSON.stringify(sealed) }],
      ...(structured ? { structuredContent: structured } : {}),
    };
  }

  async startStdio(): Promise<void> {
    const instructions = await this.connectUpstreams();
    const server = new Server(
      { name: 'capkernel-mcp-proxy', version: '0.0.1' },
      { capabilities: { tools: {} }, instructions },
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => {
      const tools = await this.refreshTools();
      return {
        tools: tools.map((t) => ({
          name: t.name,
          ...(t.description ? { description: t.description } : {}),
          inputSchema: t.inputSchema ?? { type: 'object' as const, properties: {} },
        })),
      };
    });
    server.setRequestHandler(CallToolRequestSchema, async (req) => {
      return this.handleCallTool(req.params.name, req.params.arguments ?? {});
    });
    const transport = new StdioServerTransport(this.#opts.stdin, this.#opts.stdout);
    transport.onclose = () => {
      void this.close();
    };
    this.#server = server;
    this.#serverTransport = transport;
    await server.connect(transport);
    logErr(`ready (session=${this.session.id}, pubkey=${this.session.publicKey})`);
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    try {
      await this.#server?.close();
    } catch {
      // ignore close errors
    }
    try {
      await this.#serverTransport?.close();
    } catch {
      // ignore
    }
    for (const up of this.#upstreams) {
      try {
        await up.client.close();
      } catch {
        // ignore
      }
      try {
        await up.transport.close();
      } catch {
        // ignore
      }
    }
  }
}

function extractUpstreamPayload(res: Awaited<ReturnType<Client['callTool']>>): unknown {
  if ('structuredContent' in res && res.structuredContent && typeof res.structuredContent === 'object') {
    return res.structuredContent;
  }
  const content = 'content' in res && Array.isArray(res.content) ? res.content : [];
  if (content.length === 1 && content[0]?.type === 'text' && typeof content[0].text === 'string') {
    const text = content[0].text;
    try {
      return JSON.parse(text);
    } catch {
      return { text };
    }
  }
  return { content };
}
