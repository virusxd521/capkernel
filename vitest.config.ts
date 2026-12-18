import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
    testTimeout: 60_000,
    hookTimeout: 60_000,
    env: {
      MOCK_LLM: process.env.MOCK_LLM ?? '1',
    },
  },
});
