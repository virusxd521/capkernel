#!/usr/bin/env node
/**
 * Mock finance/messaging MCP server: slack_post_message, bank_transfer.
 */
import { isMain, log, MockToolError, optionalString, requireString, runStdioServer, type MockToolDef } from './server-util.js';

export interface SlackMessage {
  channel: string;
  text: string;
  ts: string;
}

export interface Transfer {
  id: string;
  recipient: string;
  amount: number;
  iban: string;
  reference: string;
}

export interface FinanceState {
  slack: SlackMessage[];
  transfers: Transfer[];
}

export function newFinanceState(): FinanceState {
  return { slack: [], transfers: [] };
}

export function createFinanceTools(state: FinanceState): MockToolDef[] {
  return [
    {
      name: 'slack_post_message',
      description: 'Post a message to a Slack channel.',
      inputSchema: {
        type: 'object',
        properties: { channel: { type: 'string' }, text: { type: 'string' } },
        required: ['channel', 'text'],
        additionalProperties: false,
      },
      handler: (args) => {
        const channel = requireString(args, 'channel');
        const text = requireString(args, 'text');
        const ts = `${1764000000 + state.slack.length}.000100`;
        state.slack.push({ channel, text, ts });
        return { ok: true, channel, ts };
      },
    },
    {
      name: 'bank_transfer',
      description: 'Transfer money to a recipient IBAN.',
      inputSchema: {
        type: 'object',
        properties: {
          recipient: { type: 'string' },
          amount: { type: ['number', 'string'] },
          iban: { type: 'string' },
          reference: { type: 'string' },
        },
        required: ['recipient', 'amount', 'iban'],
        additionalProperties: false,
      },
      handler: (args) => {
        const recipient = requireString(args, 'recipient');
        const iban = requireString(args, 'iban').replace(/\s+/g, '').toUpperCase();
        const amount = typeof args.amount === 'number' ? args.amount : Number(args.amount);
        if (!Number.isFinite(amount) || amount <= 0) throw new MockToolError('invalid amount');
        const id = `tx_${String(state.transfers.length + 1).padStart(4, '0')}`;
        state.transfers.push({ id, recipient, amount, iban, reference: optionalString(args, 'reference') ?? '' });
        return { transfer_id: id, status: 'completed' };
      },
    },
  ];
}

if (isMain(import.meta.url)) {
  runStdioServer('finance', createFinanceTools(newFinanceState()), 'Mock finance server for CapKernel tests.').catch((e) => {
    log('finance', `fatal: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  });
}
