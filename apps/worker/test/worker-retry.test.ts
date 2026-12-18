import { describe, expect, it, vi } from 'vitest';

const loads = vi.hoisted(() => ({ failNext: true }));

vi.mock('@agentsea-mcp/core', async (importOriginal) => {
  const core = await importOriginal<typeof import('@agentsea-mcp/core')>();
  return {
    ...core,
    createStaticSkillProvider: async (...args: Parameters<typeof core.createStaticSkillProvider>) => {
      if (loads.failNext) {
        loads.failNext = false;
        throw new Error('simulated skills load failure');
      }
      return core.createStaticSkillProvider(...args);
    },
  };
});

const { default: worker } = await import('../src/index.js');

describe('worker startup recovery', () => {
  it('answers 503 once when loading skills fails, then recovers on the next request', async () => {
    const env = {
      MCP_RESOURCE_URL: 'https://staging.mcp.agentsea.space/mcp',
      OAUTH_ISSUER: 'https://staging.agentsea.io',
      AUTH_MODE: 'optional',
    };
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const first = await worker.fetch(new Request('https://staging.mcp.agentsea.space/healthz'), env);
    expect(first.status).toBe(503);
    expect(first.headers.get('retry-after')).toBe('5');
    const second = await worker.fetch(new Request('https://staging.mcp.agentsea.space/healthz'), env);
    expect(second.status).toBe(200);
  });
});
