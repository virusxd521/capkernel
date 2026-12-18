/**
 * Shared helper: exposes a set of mock tools as a real MCP stdio server using
 * the official @modelcontextprotocol/sdk. Logs go to stderr only.
 */
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

export interface MockToolDef {
  name: string;
  description: string;
  inputSchema: { type: 'object'; properties: Record<string, unknown>; required?: string[]; additionalProperties?: boolean };
  handler: (args: Record<string, unknown>) => unknown;
}

export class MockToolError extends Error {}

export function requireString(args: Record<string, unknown>, key: string): string {
  const v = args[key];
  if (typeof v !== 'string' || v.length === 0) throw new MockToolError(`missing or invalid string argument: ${key}`);
  return v;
}

export function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string') throw new MockToolError(`invalid string argument: ${key}`);
  return v;
}

export function log(server: string, msg: string): void {
  process.stderr.write(`[mock:${server}] ${msg}\n`);
}

export function isMain(metaUrl: string): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}

/** Calls a mock tool in-process, returning the MCP CallToolResult shape. */
export function callMockTool(tools: readonly MockToolDef[], name: string, args: Record<string, unknown>) {
  const tool = tools.find((t) => t.name === name);
  if (!tool) return { content: [{ type: 'text' as const, text: `unknown tool ${name}` }], isError: true };
  try {
    const result = tool.handler(args ?? {});
    const structured = result && typeof result === 'object' && !Array.isArray(result) ? (result as Record<string, unknown>) : { result };
    return { content: [{ type: 'text' as const, text: JSON.stringify(structured) }], structuredContent: structured };
  } catch (e) {
    return { content: [{ type: 'text' as const, text: e instanceof Error ? e.message : String(e) }], isError: true };
  }
}

export async function runStdioServer(name: string, tools: readonly MockToolDef[], instructions?: string): Promise<void> {
  const server = new Server(
    { name: `capkernel-mock-${name}`, version: '0.0.1' },
    { capabilities: { tools: {} }, ...(instructions ? { instructions } : {}) },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;
    log(name, `call ${req.params.name}`);
    return callMockTool(tools, req.params.name, args);
  });
  await server.connect(new StdioServerTransport());
  log(name, 'ready on stdio');
}
