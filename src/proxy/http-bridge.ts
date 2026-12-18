/**
 * Localhost Kernel HTTP Bridge (`src/proxy/http-bridge.ts`, spec §5.2).
 *
 * Exposes `KernelSession` over `127.0.0.1` JSON endpoints for non-MCP harnesses
 * such as AgentDojo (`capkernel serve --port 7900`):
 *   POST /v1/session
 *   POST /v1/before-call
 *   POST /v1/after-call
 *   POST /v1/cap-extract
 *   POST /v1/cap-summarize
 *   POST /v1/render-display
 */
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { capError } from '../errors.js';
import { KernelSession, type KernelMode } from '../kernel.js';
import type { McpToolDescriptor } from '../policy/auto-classify.js';
import { loadPolicy, type Policy } from '../policy/schema.js';
import type { QuarantinedLLM } from '../declassify/quarantined-llm.js';
import { PLANNER_HANDLE_GRAMMAR, VIRTUAL_TOOLS } from './planner-prompt.js';

export interface HttpBridgeOptions {
  policy: Policy;
  mode?: KernelMode;
  port?: number;
  host?: string;
  auditLogPath?: string;
  qllm?: QuarantinedLLM;
}

export interface RunningHttpBridge {
  readonly server: http.Server;
  readonly host: string;
  readonly port: number;
  readonly url: string;
  getSession(id: string): KernelSession | undefined;
  close(): Promise<void>;
}

const MAX_BODY_BYTES = 8 * 1024 * 1024;

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body, 'utf8'),
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) throw new Error('CAP_BAD_REQUEST');
    chunks.push(buf);
  }
  if (total === 0) return {};
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('CAP_BAD_REQUEST');
  }
  return parsed as Record<string, unknown>;
}

export async function startHttpBridge(opts: HttpBridgeOptions): Promise<RunningHttpBridge> {
  const host = opts.host ?? '127.0.0.1';
  const requestedPort = opts.port ?? 7900;
  const sessions = new Map<string, KernelSession>();

  const requireSession = (body: Record<string, unknown>, res: ServerResponse): KernelSession | null => {
    const id = typeof body.session_id === 'string' ? body.session_id : '';
    const s = sessions.get(id);
    if (!s) {
      sendJson(res, 404, { ok: false, error: capError({ code: 'CAP_SESSION_UNKNOWN', reason: 'unknown session_id' }) });
      return null;
    }
    return s;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', `http://${host}`);
      if (req.method === 'GET' && url.pathname === '/v1/health') {
        sendJson(res, 200, {
          ok: true,
          sessions: sessions.size,
          instructions: PLANNER_HANDLE_GRAMMAR,
          virtual_tools: VIRTUAL_TOOLS,
        });
        return;
      }
      if (req.method !== 'POST') {
        sendJson(res, 405, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'method not allowed' }) });
        return;
      }

      const body = await readJsonBody(req);

      if (url.pathname === '/v1/session') {
        const policy = typeof body.policy_path === 'string' ? loadPolicy(body.policy_path) : opts.policy;
        const auditLogPath = typeof body.audit_log_path === 'string' ? body.audit_log_path : opts.auditLogPath;
        const mode: KernelMode =
          body.mode === 'watch-only' || body.mode === 'enforce' ? body.mode : (opts.mode ?? 'enforce');
        const session = new KernelSession({
          policy,
          mode,
          ...(auditLogPath ? { auditLogPath } : {}),
          ...(opts.qllm ? { qllm: opts.qllm } : {}),
        });
        if (Array.isArray(body.discovered_tools)) {
          session.registerDiscoveredTools(body.discovered_tools as McpToolDescriptor[]);
        }
        sessions.set(session.id, session);
        sendJson(res, 200, {
          ok: true,
          session_id: session.id,
          public_key: session.publicKey,
          instructions: PLANNER_HANDLE_GRAMMAR,
          virtual_tools: VIRTUAL_TOOLS,
        });
        return;
      }

      const session = requireSession(body, res);
      if (!session) return;

      if (url.pathname === '/v1/before-call') {
        const tool = typeof body.tool === 'string' ? body.tool : '';
        const args = body.arguments ?? body.args ?? {};
        const r = session.beforeCall(tool, args);
        if (!r.allowed) {
          sendJson(res, 200, { allowed: false, call_id: r.callId, error: r.error });
          return;
        }
        sendJson(res, 200, { allowed: true, call_id: r.callId, arguments: r.args, args: r.args });
        return;
      }

      if (url.pathname === '/v1/after-call') {
        const tool = typeof body.tool === 'string' ? body.tool : '';
        const callId = typeof body.call_id === 'string' ? body.call_id : 'http';
        if (typeof body.error === 'string' && body.error.length > 0) {
          const handle = session.sealUpstreamText(tool, callId, body.error);
          sendJson(res, 200, {
            ok: true,
            sealed: {
              error: capError({ code: 'CAP_UPSTREAM_ERROR', tool, reason: 'upstream tool failed' }),
              message_handle: handle,
            },
          });
          return;
        }
        const sealed = session.afterCall(tool, callId, body.result ?? null);
        sendJson(res, 200, { ok: true, sealed });
        return;
      }

      if (url.pathname === '/v1/cap-extract') {
        const payload =
          body.arguments && typeof body.arguments === 'object'
            ? body.arguments
            : {
                handle: body.handle,
                schema: body.schema,
                ...(body.field_hint !== undefined ? { field_hint: body.field_hint } : {}),
                ...(body.enum_values !== undefined ? { enum_values: body.enum_values } : {}),
              };
        const r = await session.capExtract(payload);
        sendJson(res, 200, r.ok ? { ok: true, result: r.result } : { ok: false, error: r.error });
        return;
      }

      if (url.pathname === '/v1/cap-summarize') {
        const payload =
          body.arguments && typeof body.arguments === 'object'
            ? body.arguments
            : { handle: body.handle, max_words: body.max_words };
        const r = await session.capSummarize(payload);
        sendJson(res, 200, r.ok ? { ok: true, result: r.result } : { ok: false, error: r.error });
        return;
      }

      if (url.pathname === '/v1/render-display') {
        const rawText = typeof body.text === 'string' ? body.text : typeof body.final_text === 'string' ? body.final_text : '';
        const text = session.renderDisplay(rawText);
        sendJson(res, 200, { ok: true, text });
        return;
      }

      sendJson(res, 404, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'unknown endpoint' }) });
    } catch {
      sendJson(res, 400, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'malformed request' }) });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  return {
    server,
    host,
    port: addr.port,
    url: `http://${host}:${addr.port}`,
    getSession: (id) => sessions.get(id),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
