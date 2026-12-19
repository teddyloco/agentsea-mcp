/**
 * Wall-clock and CPU-time bounds in the tests are written for an idle machine. A shared CI runner
 * stretches them several times over, so each bound is multiplied by PERF_BUDGET_MULTIPLIER: 1 when
 * unset (local runs keep the tight bound), and the CI workflow sets a larger factor. The same factor
 * widens vitest's per-test timeout (vitest.config.ts).
 *
 * The bounds guard against work that explodes (exponential backtracking, a quadratic scan, an
 * unbudgeted loop), which runs for many seconds to minutes or never ends, not against a few percent
 * of drift. A factor of a few keeps every such regression far outside the bound; do not raise it to
 * absorb a real slowdown.
 */
function parseMultiplier(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return 1;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 1) {
    throw new Error(`PERF_BUDGET_MULTIPLIER must be a number of at least 1, got "${raw}"`);
  }
  return value;
}

const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;

/** The factor applied to every timing bound; 1 unless PERF_BUDGET_MULTIPLIER is set. */
export const PERF_BUDGET_MULTIPLIER = parseMultiplier(env?.PERF_BUDGET_MULTIPLIER);

/** A timing bound in milliseconds, widened by the multiplier. */
export const perfBudget = (ms: number): number => ms * PERF_BUDGET_MULTIPLIER;
