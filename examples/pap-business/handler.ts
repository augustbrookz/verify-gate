/**
 * Personal Agent Protocol (PAP 1.0, personalagentprotocol.org) reference example: a BUSINESS-SIDE endpoint that
 * performs a write-scope action (a refund) for a user's personal agent, through the Xyntherium gate, and returns
 * a signed receipt. Gate hardening round 3, phase E.
 *
 * What PAP 1.0 defines, and this follows:
 *   - every request carries `Poppy-Version` and a `Poppy-Session` JWT (signed per request by the agent's delegated
 *     key) with an OAuth access token; scopes are names the company defines (here `refunds:write`);
 *   - a write needs approval (Operations extension, version 3): the first request is refused with HTTP 403
 *     { "error": "approval_required", "operation": { operation_id, revision, summary, terms, expires_at } }; the
 *     agent repeats the same request with `Poppy-Approval` (operation_id, revision, approver); the company performs
 *     each operation at most once, answers 503 + Retry-After while it is in progress, and declines with 403
 *     { "error": "approval_declined", operation_id, revision, reason, alternative }.
 *
 * What PAP 1.0 does NOT define, and this adds (named so, not presented as part of PAP):
 *   - a receipt: PAP has no receipt, confirmation or response-signature field. The answer carries
 *     `xyntherium: { decision, receipt_url }` in its body and an `Xyntherium-Receipt` header with the receipt URL;
 *   - how a company checks a Session: this example takes a `verifySession` function. A real one checks the JWT's
 *     typ, aud, htm/htu, iat window and ath, and the delegation chain, as PAP §5 says;
 *   - payments under the Operations extension: PAP lists them as open. A refund here is an ordinary write.
 */
import type { ExecuteResult, Xnt } from '../../packages/agent/src/index';

export interface Session {
  ok: boolean;
  client_id: string;
  user_id: string;
  scopes: string[];
}

export interface Operation {
  operation_id: string;
  revision: number;
  summary: string;
  terms: Record<string, unknown>;
  expires_at: string;
  state: 'proposed' | 'performing' | 'performed';
  result?: { status: number; body: unknown; receipt_url: string | null };
}

export interface Deps {
  xnt: Xnt;
  verifySession: (req: Request) => Promise<Session>;
  operations: Map<string, Operation>;
  /** The refund itself, run only after the gate allows. */
  perform: (order: string, amount: number, token: unknown) => Promise<{ refund_id: string }>;
  /** Evidence the gate should require: the verify_action receipt that the refund is owed. */
  evidenceFor: (order: string) => { id: string; verify_action: string }[];
  now?: () => Date;
  newId?: () => string;
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

export async function refundEndpoint(req: Request, d: Deps): Promise<Response> {
  if (req.headers.get('poppy-version') !== '1.0') return json(400, { error: 'version_unsupported' });
  const s = await d.verifySession(req);
  if (!s.ok) return json(400, { error: 'invalid_session' });
  if (!s.scopes.includes('refunds:write')) return json(403, { error: 'insufficient_scope' }, { 'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="refunds:write"' });
  const body = (await req.json().catch(() => null)) as { order?: string; amount?: number } | null;
  if (!body || typeof body.order !== 'string' || typeof body.amount !== 'number') return json(400, { error: 'invalid_request', error_description: 'Send { "order", "amount" }.' });
  const now = d.now?.() ?? new Date();
  const approval = req.headers.get('poppy-approval');

  if (!approval) {
    // First request: refuse, and describe what would be done (Operations extension).
    const op: Operation = { operation_id: d.newId?.() ?? crypto.randomUUID(), revision: 1, summary: `Refund ${body.amount} on order ${body.order}`, terms: { order: body.order, amount: body.amount }, expires_at: new Date(now.getTime() + 15 * 60_000).toISOString(), state: 'proposed' };
    d.operations.set(op.operation_id, op);
    const { state: _s, result: _r, ...operation } = op;
    return json(403, { error: 'approval_required', operation });
  }

  const a = Object.fromEntries(approval.split(',').map((kv) => kv.trim().split('=').map((x) => x.trim().replace(/^"|"$/g, '')))) as Record<string, string>;
  const op = d.operations.get(a.operation_id ?? '');
  if (!op || String(op.revision) !== a.revision || !['user', 'agent'].includes(a.approver)) return json(403, { error: 'approval_declined', operation_id: a.operation_id ?? null, revision: Number(a.revision) || null, reason: 'unknown_operation_or_revision', alternative: 'Send the request again without Poppy-Approval for a new operation.' });
  if (Date.parse(op.expires_at) < now.getTime()) return json(403, { error: 'approval_declined', operation_id: op.operation_id, revision: op.revision, reason: 'expired', alternative: 'Ask again.' });
  if ((op.terms as { order: string }).order !== body.order || (op.terms as { amount: number }).amount !== body.amount) return json(403, { error: 'approval_declined', operation_id: op.operation_id, revision: op.revision, reason: 'request_differs_from_approved_terms', alternative: 'Repeat the exact request that was approved.' });
  // At most once: a performed operation answers its stored result; one in progress asks the agent to wait.
  if (op.state === 'performed' && op.result) return json(op.result.status, op.result.body, op.result.receipt_url ? { 'Xyntherium-Receipt': op.result.receipt_url } : {});
  if (op.state === 'performing') return json(503, { error: 'in_progress' }, { 'Retry-After': '2' });
  op.state = 'performing';

  // The gate decides whether this refund runs: the agent's approval is the agent's word, not evidence.
  const g: ExecuteResult = await d.xnt.execute({
    action: { principal: `pap:${s.client_id}`, action: 'refund.issue', target: `order:${body.order}`, parameters: { amount: body.amount }, scope: [`orders:${body.order}`] },
    policy: { rules: [{ id: 'refund-cap', type: 'max_value', field: 'amount', max: 500 }] },
    evidence: d.evidenceFor(body.order),
    on_behalf_of: s.user_id,
    limits: { amount: body.amount },
  });
  if (!g.proceed) {
    op.state = 'proposed';
    return json(403, { error: 'approval_declined', operation_id: op.operation_id, revision: op.revision, reason: `gate_${g.decision.toLowerCase()}`, alternative: g.reasons.map((r) => r.code).join(', ') || 'none', xyntherium: { decision: g.decision, receipt_url: g.receipt_url } });
  }
  const done = await d.perform(body.order, body.amount, g.token);
  const result = { status: 200, body: { ...done, operation_id: op.operation_id, xyntherium: { decision: g.decision, mode: g.mode, receipt_url: g.receipt_url } }, receipt_url: g.receipt_url };
  op.state = 'performed';
  op.result = result;
  return json(200, result.body, g.receipt_url ? { 'Xyntherium-Receipt': g.receipt_url } : {});
}
