import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    // Preserve the actual offline stylesheet in report contract tests.
    css: { include: [/htmlReport\/report\.css/] },
    include: ['tests/**/*.test.ts'],
  },
});
