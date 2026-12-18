#!/usr/bin/env node
// Drives the federation proof against a running STAGING gateway (see stage-federation.sh).
// Registers two read-only upstream MCP servers and proves, through /mcp, that discovered tools stay
// quarantined until an admin approves their reviewed fingerprint, that an approved tool is callable
// through mcp_call_tool, and that a tool nobody approved is refused.
// Inputs are environment variables only; no value is ever printed.
//   STAGE_URL, STAGE_INVOKE_TOKEN, STAGE_ADMIN_TOKEN
//   BRAIN_URL, BRAIN_TOKEN, BRAIN_PROBE_TOOL, BRAIN_PROBE_ARGS (JSON), BRAIN_REFUSED_TOOL
//   AMON_URL, AMON_TOKEN, AMON_PROBE_TOOL, AMON_PROBE_ARGS (JSON), AMON_REFUSED_TOOL
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const base = need('STAGE_URL');
const invokeToken = need('STAGE_INVOKE_TOKEN');
const adminToken = need('STAGE_ADMIN_TOKEN');

const upstreams = [
  {
    name: 'company-brain',
    url: need('BRAIN_URL'),
    token: need('BRAIN_TOKEN'),
    probe: need('BRAIN_PROBE_TOOL'),
    args: JSON.parse(need('BRAIN_PROBE_ARGS')),
    refused: need('BRAIN_REFUSED_TOOL'),
  },
  {
    name: 'amon-media',
    url: need('AMON_URL'),
    token: need('AMON_TOKEN'),
    probe: need('AMON_PROBE_TOOL'),
    args: JSON.parse(need('AMON_PROBE_ARGS')),
    refused: need('AMON_REFUSED_TOOL'),
  },
];

let failures = 0;
function step(ok, label, detail = '') {
  if (!ok) failures += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail ? ` - ${detail}` : ''}`);
}

async function rest(method, path, token, body) {
  const res = await fetch(`${base}/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, body: json };
}

const client = new Client({ name: 'stage-federation', version: '1.0.0' });
await client.connect(
  new StreamableHTTPClientTransport(new URL('/mcp', base), {
    requestInit: { headers: { Authorization: `Bearer ${invokeToken}` } },
  }),
);

const textOf = (result) => result.content?.find((part) => part.type === 'text')?.text ?? '';
async function metaCall(tool, args) {
  const result = await client.callTool({
    name: 'mcp_call_tool',
    arguments: { server: tool.server, tool: tool.tool, arguments: args },
  });
  let parsed;
  try {
    parsed = JSON.parse(textOf(result));
  } catch {
    parsed = undefined;
  }
  return { result, parsed };
}

// 1. Register the upstreams (credential sealed by the gateway, never echoed).
const ids = new Map();
for (const u of upstreams) {
  const res = await rest('POST', '/connections', adminToken, {
    name: u.name,
    url: u.url,
    credential: { type: 'headers', headers: { Authorization: `Bearer ${u.token}` } },
  });
  const catalog = res.body?.catalog;
  ids.set(u.name, res.body?.connection?.id);
  step(
    res.status === 201 && catalog?.total > 0 && catalog.quarantined === catalog.total,
    `${u.name}: registered, tools discovered and all quarantined`,
    `http ${res.status}, catalog total=${catalog?.total} quarantined=${catalog?.quarantined}`,
  );
}

// 2. Quarantine holds: the agent sees the servers but no tool and cannot call one.
const servers = await client.callTool({ name: 'mcp_list_servers', arguments: {} });
const names = (servers.structuredContent?.servers ?? []).map((s) => s.name).sort();
step(
  upstreams.every((u) => names.includes(u.name)),
  'mcp_list_servers lists both upstreams',
  names.join(','),
);
const before = await client.callTool({ name: 'mcp_search_tools', arguments: { query: '' } });
step((before.structuredContent?.results ?? []).length === 0, 'mcp_search_tools finds no quarantined tool');
for (const u of upstreams) {
  const { result, parsed } = await metaCall({ server: u.name, tool: u.probe }, u.args);
  step(
    result.isError === true && parsed?.error?.code === 'tool_not_found',
    `${u.name}.${u.probe}: call refused while quarantined`,
    parsed?.error?.code,
  );
}

// 3. The invoke token cannot approve; only the admin token can, and only for the reviewed fingerprint.
const first = upstreams[0];
const listed = await rest('GET', `/connections/${ids.get(first.name)}/tools`, adminToken);
const probeRow = listed.body?.items?.find((t) => t.name === first.probe);
const denied = await rest('PATCH', `/connections/${ids.get(first.name)}/tools/${first.probe}`, invokeToken, {
  approve: true,
  fingerprint: probeRow?.fingerprint,
});
step(denied.status === 403, 'invoke token cannot approve a tool', `http ${denied.status}`);

for (const u of upstreams) {
  const rows = await rest('GET', `/connections/${ids.get(u.name)}/tools`, adminToken);
  const row = rows.body?.items?.find((t) => t.name === u.probe);
  const approved = await rest('PATCH', `/connections/${ids.get(u.name)}/tools/${u.probe}`, adminToken, {
    approve: true,
    fingerprint: row?.fingerprint,
  });
  step(
    approved.status === 200 && approved.body?.tool?.state !== 'quarantined',
    `${u.name}.${u.probe}: admin approved the reviewed fingerprint`,
    `http ${approved.status}, state=${approved.body?.tool?.state}`,
  );
}

// 4. The approved read-only tool is discoverable and callable; a call the policy holds is decided by
//    the admin (a different client than the caller) and repeated with its approvalId.
for (const u of upstreams) {
  const found = await client.callTool({ name: 'mcp_search_tools', arguments: { query: u.probe } });
  const hit = (found.structuredContent?.results ?? []).some((r) => r.tool === u.probe || r.name === u.probe);
  step(hit, `${u.name}.${u.probe}: discoverable after approval`);
  const args = { server: u.name, tool: u.probe, arguments: u.args };
  let result = await client.callTool({ name: 'mcp_call_tool', arguments: args });
  let note = 'direct';
  if (result.structuredContent?.status === 'approval_required') {
    const approvalId = result.structuredContent.approvalId;
    const decided = await rest('POST', `/approvals/${approvalId}/decision`, adminToken, { decision: 'approved' });
    result = await client.callTool({ name: 'mcp_call_tool', arguments: { ...args, approvalId } });
    note = `held by policy, admin decision http ${decided.status}, repeated with approvalId`;
  }
  step(
    result.isError !== true && textOf(result).length > 0,
    `${u.name}.${u.probe}: callable through mcp_call_tool`,
    `${note}, ${textOf(result).length} bytes of result`,
  );
}

// 5. A tool nobody approved stays refused even though its server is connected.
for (const u of upstreams) {
  const { result, parsed } = await metaCall({ server: u.name, tool: u.refused }, {});
  step(
    result.isError === true && parsed?.error?.code === 'tool_not_found',
    `${u.name}.${u.refused}: never approved, call refused`,
    parsed?.error?.code,
  );
}

await client.close();
console.log(failures === 0 ? 'FEDERATION PROOF OK' : `FEDERATION PROOF FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
