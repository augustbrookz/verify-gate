/**
 * The same refusal over MCP: an agent's tool loop that calls authorize_action on Xyntherium's MCP server before
 * any tool that changes something, and calls the tool only on ALLOW. A plain Streamable HTTP client, no SDK.
 *
 *   XYN_API_KEY=xyn_live_… node examples/action-gate/mcp-client.mjs
 *
 * Docs: https://www.xyntherium.com/docs/action-gate
 */
let id = 0;

/** One JSON-RPC call to the MCP server. */
export async function rpc({ apiKey, url = 'https://www.xyntherium.com/mcp?toolset=all', fetchImpl = fetch }, method, params) {
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', authorization: `Bearer ${apiKey}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
  });
  const body = await res.json().catch(() => null);
  if (!res.ok || !body || body.error) throw new Error(`MCP ${method} failed (${res.status}): ${body?.error?.message ?? 'no answer'}`);
  return body.result;
}

/**
 * Run one tool call through the gate. `tools` maps a tool's name to your own function. Returns what the tool
 * returned and the decision_id, or `{ refused }` with the decision when it was not ALLOW.
 */
export async function gatedCall(opts, tools, { tool, fields, contract, records = [] }) {
  const r = await rpc(opts, 'tools/call', { name: 'authorize_action', arguments: { action: { tool, fields }, contract, records } });
  const decision = r.structuredContent;
  if (r.isError || !decision || decision.decision !== 'ALLOW') return { refused: decision ?? { decision: 'ERROR', reasons: [r.content?.[0]?.text ?? 'no decision'] } };
  const performed_at = new Date().toISOString();
  const result = await tools[tool](Object.freeze(structuredClone(fields)));
  return { result, decision_id: decision.decision_id, manifest: { tool, fields }, performed_at };
}

// Run directly: one allowed refund and one that needs an approval, against an inline contract.
if (import.meta.url === `file://${process.argv[1]}`) {
  const apiKey = process.env.XYN_API_KEY;
  if (!apiKey) {
    console.error('set XYN_API_KEY (https://www.xyntherium.com/account/api-keys)');
    process.exit(2);
  }
  const contract = { rules: [{ id: 'approval-over-500', type: 'amount_requires_approval', field: 'amount', over: 500, approval_phrases: ['approved by'] }] };
  const tools = { issue_refund: async (f) => ({ refunded: f.amount }) };
  for (const amount of [120, 612]) {
    const out = await gatedCall({ apiKey }, tools, { tool: 'issue_refund', fields: { order_id: 'A-1001', amount, currency: 'USD' }, contract });
    console.log(amount, out.refused ? `refused: ${out.refused.decision}` : `done, decision ${out.decision_id}`);
  }
}
