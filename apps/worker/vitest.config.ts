import { defineConfig } from 'vitest/config';
import { perfBudget } from '../../packages/core/test/perf-budget.js';

// Vitest's own defaults (5 s per test, 10 s per hook), widened by PERF_BUDGET_MULTIPLIER so a test
// that is slow only because the runner is loaded does not time out.
export default defineConfig({
  test: { testTimeout: perfBudget(5_000), hookTimeout: perfBudget(10_000) },
});
