// Marks CLI + mock MCP server entrypoints as executable after `tsc`.
import { chmodSync, existsSync } from 'node:fs';

const entrypoints = [
  'dist/index.js',
  'dist/mock-tools/email-mcp.js',
  'dist/mock-tools/web-mcp.js',
  'dist/mock-tools/finance-mcp.js',
];
for (const file of entrypoints) {
  if (existsSync(file)) chmodSync(file, 0o755);
}
