/**
 * An agent that refuses to act without ALLOW: authorize_action as a plain function wrapper.
 *
 *   import { gated } from './gate.mjs';
 *   const refund = gated({ apiKey: process.env.XYN_API_KEY, contract: 'refunds' }, 'issue_refund', issueRefund);
 *   const out = await refund({ order_id: 'A-1001', amount: 120, currency: 'USD' }, { records });
 *
 * Xyntherium is advisory: it holds no credentials and blocks nothing. This wrapper is what makes the decision
 * binding, in your own code: `act` runs only on ALLOW, with exactly the fields that were authorized, and inside
 * the window. Afterward, send verify_action the returned decision_id, the same tool and fields as `manifest`, and
 * `performed_at`, with the records that show what happened (docs: https://www.xyntherium.com/docs/action-gate).
 *
 * No dependencies; Node 18+ (global fetch).
 */
export class NotAllowed extends Error {
  constructor(decision) {
    super(`${decision.decision}: ${decision.reasons?.[0] ?? decision.summary ?? 'not allowed'}`);
    this.name = 'NotAllowed';
    this.decision = decision;
  }
}

/** Ask the contract. Returns the decision as the API sent it; throws on an HTTP error (never treat that as ALLOW). */
export async function authorize({ apiKey, base = 'https://www.xyntherium.com', fetchImpl = fetch }, body) {
  const res = await fetchImpl(`${base}/v1/authorize/action`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => null);
  if (!res.ok || !json || typeof json.decision !== 'string') throw new Error(`authorize_action failed (${res.status}): ${json?.error?.message ?? 'no decision'}`);
  return json;
}

/**
 * Wrap a tool so it runs only on ALLOW. `act(fields)` is your own function that does the action with your own
 * credentials; Xyntherium never sees them.
 */
export function gated(opts, tool, act) {
  return async (fields, { records = [], windowSeconds } = {}) => {
    const decision = await authorize(opts, { action: { tool, fields }, contract: opts.contract, records, ...(windowSeconds ? { window_seconds: windowSeconds } : {}) });
    if (decision.decision !== 'ALLOW') throw new NotAllowed(decision);
    const now = Date.now();
    if (now > Date.parse(decision.expires_at)) throw new NotAllowed({ ...decision, decision: 'EXPIRED', reasons: [`The decision expired at ${decision.expires_at}.`] });
    // Act with a frozen copy of exactly the fields that were authorized.
    const authorized = structuredClone(fields);
    const performed_at = new Date(now).toISOString();
    const result = await act(Object.freeze(authorized));
    return { result, decision_id: decision.decision_id, receipt_url: decision.receipt_url, manifest: { tool, fields: authorized }, performed_at };
  };
}
