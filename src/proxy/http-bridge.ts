/**
 * Localhost Kernel HTTP Bridge (`src/proxy/http-bridge.ts`, spec §5.2).
 *
 * Exposes `KernelSession` over `127.0.0.1` JSON endpoints for non-MCP harnesses
 * such as AgentDojo (`node dist/index.js serve --port 7900`):
 *   GET  /v1/health
 *   POST /v1/session
 *   POST /v1/before-call
 *   POST /v1/after-call
 *   POST /v1/cap-extract
 *   POST /v1/cap-summarize
 *   POST /v1/render-display
 *
 * Security hardening:
 *   - Strict Host header allowlist (blocks DNS rebinding)
 *   - Rejects browser Origin headers (blocks cross-origin browser requests)
 *   - Requires `application/json` Content-Type on POST (blocks text/plain simple CORS)
 *   - Optional constant-time Bearer token (`authToken` / `--token` / `CAPKERNEL_BRIDGE_TOKEN`)
 *   - Server-pinned policy and audit log path only (caller-supplied paths are rejected)
 *   - Bounded session map to prevent unbounded memory growth
 */
import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { capError } from '../errors.js';
import { KernelSession, type KernelMode } from '../kernel.js';
import type { McpToolDescriptor } from '../policy/auto-classify.js';
import type { Policy } from '../policy/schema.js';
import type { QuarantinedLLM } from '../declassify/quarantined-llm.js';
import { PLANNER_HANDLE_GRAMMAR, VIRTUAL_TOOLS } from './planner-prompt.js';

export interface HttpBridgeOptions {
  policy: Policy;
  mode?: KernelMode;
  port?: number;
  host?: string;
  auditLogPath?: string;
  qllm?: QuarantinedLLM;
  /** Optional Bearer token required on all /v1/* requests. */
  authToken?: string;
  /** Maximum concurrent in-memory sessions before oldest is evicted (default 256). */
  maxSessions?: number;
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
const DEFAULT_MAX_SESSIONS = 256;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body, 'utf8'),
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function normalizeHostHeader(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  const validPort = (p: string): boolean => {
    if (!/^\d{1,5}$/.test(p)) return false;
    const n = Number(p);
    return n >= 1 && n <= 65535;
  };
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end < 0) return null;
    const rest = trimmed.slice(end + 1);
    if (rest && (!rest.startsWith(':') || !validPort(rest.slice(1)))) return null;
    return trimmed.slice(0, end + 1);
  }
  const colon = trimmed.indexOf(':');
  if (colon >= 0) {
    if (!validPort(trimmed.slice(colon + 1))) return null;
    return trimmed.slice(0, colon);
  }
  return trimmed;
}

function hasDuplicateHostHeader(rawHeaders: readonly string[]): boolean {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i]?.toLowerCase() === 'host') {
      count++;
      if (count > 1) return true;
    }
  }
  return false;
}

function formatUrlHost(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

function isBlockedFetchSite(raw: string | string[] | undefined): boolean {
  if (raw === undefined) return false;
  const val = (Array.isArray(raw) ? raw.join(',') : raw).trim().toLowerCase();
  if (!val) return false;
  return val !== 'same-origin' && val !== 'none';
}

function isAllowedHostHeader(rawHost: string | undefined, bindHost: string): boolean {
  const parsed = normalizeHostHeader(rawHost);
  if (!parsed) return false;
  const normalizedBind = bindHost.toLowerCase();
  if (LOOPBACK_HOSTS.has(normalizedBind)) {
    return LOOPBACK_HOSTS.has(parsed);
  }
  return parsed === normalizedBind || parsed === `[${normalizedBind}]`;
}

function constantTimeTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isJsonContentType(raw: string | undefined): boolean {
  if (!raw) return false;
  const mediaType = raw.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  return mediaType === 'application/json';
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
  const authToken = opts.authToken && opts.authToken.length > 0 ? opts.authToken : undefined;
  const maxSessions = Math.max(1, opts.maxSessions ?? DEFAULT_MAX_SESSIONS);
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
      if (hasDuplicateHostHeader(req.rawHeaders) || !isAllowedHostHeader(req.headers.host, host)) {
        sendJson(res, 403, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'disallowed host header' }) });
        return;
      }

      if (typeof req.headers.origin === 'string' && req.headers.origin.length > 0) {
        sendJson(res, 403, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'browser origin header rejected' }) });
        return;
      }

      if (isBlockedFetchSite(req.headers['sec-fetch-site'])) {
        sendJson(res, 403, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'cross-site browser request rejected' }) });
        return;
      }

      if (authToken) {
        const auth = req.headers.authorization;
        const provided = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7) : '';
        if (!provided || !constantTimeTokenMatch(provided, authToken)) {
          sendJson(res, 401, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'missing or invalid bearer token' }) });
          return;
        }
      }

      const urlHost = formatUrlHost(host);
      const url = new URL(req.url ?? '/', `http://${urlHost}`);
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

      if (!isJsonContentType(req.headers['content-type'])) {
        sendJson(res, 415, { ok: false, error: capError({ code: 'CAP_BAD_REQUEST', reason: 'content-type must be application/json' }) });
        return;
      }

      const body = await readJsonBody(req);

      if (url.pathname === '/v1/session') {
        if (body.policy_path !== undefined || body.audit_log_path !== undefined || body.mode !== undefined) {
          sendJson(res, 400, {
            ok: false,
            error: capError({
              code: 'CAP_BAD_REQUEST',
              reason: 'policy_path, audit_log_path, and mode are pinned by server startup flags',
            }),
          });
          return;
        }
        const mode: KernelMode = opts.mode ?? 'enforce';
        const session = new KernelSession({
          policy: opts.policy,
          mode,
          ...(opts.auditLogPath ? { auditLogPath: opts.auditLogPath } : {}),
          ...(opts.qllm ? { qllm: opts.qllm } : {}),
        });
        if (Array.isArray(body.discovered_tools)) {
          const validTools = body.discovered_tools.filter(
            (t): t is McpToolDescriptor => Boolean(t && typeof t === 'object' && !Array.isArray(t) && typeof (t as { name?: unknown }).name === 'string'),
          );
          session.registerDiscoveredTools(validTools);
        }
        if (sessions.size >= maxSessions) {
          const oldestKey = sessions.keys().next().value;
          if (oldestKey !== undefined) sessions.delete(oldestKey);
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
        try {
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
        } catch (err) {
          if (err instanceof Error && err.message === 'CAP_VAULT_ENTRY_TOO_LARGE') {
            sendJson(res, 413, {
              ok: false,
              error: capError({ code: 'CAP_BAD_REQUEST', tool, reason: 'tool output exceeds vault size limit' }),
            });
            return;
          }
          throw err;
        }
      }

      if (url.pathname === '/v1/cap-extract') {
        const payload =
          body.arguments !== undefined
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
          body.arguments !== undefined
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
    } catch (err) {
      if (!(err instanceof SyntaxError) && !(err instanceof Error && err.message === 'CAP_BAD_REQUEST')) {
        const name = err instanceof Error ? err.name : 'Error';
        process.stderr.write(`[capkernel:serve] unexpected error (${name})\n`);
      }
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
    url: `http://${formatUrlHost(host)}:${addr.port}`,
    getSession: (id) => sessions.get(id),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
