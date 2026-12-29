/**
 * The payout guard: the one call your payout service makes immediately before it hands a payment to a rail.
 *
 *   const g = await guardPayout(token, payout, { action, audience: 'payouts', apiKey });
 *   if (!g.proceed) return hold(g.reason);                       // nothing is sent
 *   await rail.submit(payout, { idempotencyKey: g.rail_idempotency_key });
 *
 * It puts the payout you are ABOUT TO SEND in place of the one that was approved, and checks the token against that: its
 * signatures, its expiry, its key, and the hash of the whole action. A changed amount, currency, payee, account, rail or
 * reference is another action, and is refused before anything leaves this machine. Then it spends the token with
 * Xyntherium, where every limit is checked again, and says proceed only when the answer says the token is spent and names
 * the payment it authorized. Anything else is "do not send": a refusal, a timeout, an answer that cannot be read.
 *
 * WHEN THE ANSWER IS LOST the token may have been spent. The guard says do not send, and a second call is refused
 * (already_used). Xyntherium shows the payment as authorized and then UNKNOWN; ask the gate for a new decision once you
 * have settled, from your own records, that nothing was sent.
 *
 * It controls the route it is called on. A payout your systems send without calling it is not stopped; send your rail's
 * settlement events to Xyntherium (POST /v1/exposure/events) and it is detected.
 */
import { verifyToken, type Action, type TokenKeys } from './index';

/** Exactly what was approved as `parameters.payment`, as you are about to send it. */
export interface PayoutDetails {
  rail: string;
  provider?: string;
  currency: string;
  amount_minor: number | string;
  minor_units?: number;
  payee: string;
  reference?: string;
  routing?: Record<string, string>;
  payee_version?: number;
  refund_of?: string;
  series?: string;
}

export interface GuardOptions {
  /** The action as the gate was asked about it. Its `parameters.payment` is replaced by `payout` before anything is checked. */
  action: Action;
  audience: string;
  apiKey: string;
  onBehalfOf?: string;
  agentId?: string;
  /** The keys to trust. Default: the ones published with this package. */
  keys?: TokenKeys;
  baseUrl?: string;
  fetch?: typeof fetch;
  /** How long to wait for the spend. Default 15 seconds. */
  timeoutMs?: number;
  now?: Date;
}

export type GuardResult =
  | { proceed: true; payment_id: string; rail_idempotency_key: string; decision_id: string }
  /**
   * `retry`: the same call may be made again (nothing was spent). Otherwise nothing is sent on the strength of this answer. That is not
   * "nothing was sent": already_used and expired say nothing of what an earlier call with the token did. Look at your own records and the
   * rail's before you ask the gate for a new decision.
   */
  | { proceed: false; reason: string; detail: string; retry: boolean };

export async function guardPayout(token: unknown, payout: PayoutDetails, o: GuardOptions): Promise<GuardResult> {
  const stop = (reason: string, detail: string, retry = false): GuardResult => ({ proceed: false, reason, detail, retry });
  try {
    if (!payout || typeof payout !== 'object' || typeof payout.rail !== 'string') return stop('no_payout', 'Pass the payout you are about to send.');
    const p = o.action?.parameters;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return stop('no_action', 'Pass the action as the gate was asked about it.');
    const doing: Action = { ...o.action, parameters: { ...(p as Record<string, unknown>), payment: payout } };
    const local = await verifyToken(token, doing, { audience: o.audience, ...(o.onBehalfOf !== undefined ? { onBehalfOf: o.onBehalfOf } : {}), ...(o.agentId !== undefined ? { agentId: o.agentId } : {}), ...(o.keys ? { keys: o.keys } : {}), ...(o.now ? { now: o.now } : {}) });
    if (!local.ok) return stop(local.refusal, local.detail);

    const f = o.fetch ?? fetch;
    const res = await f(`${o.baseUrl ?? 'https://www.xyntherium.com'}/v1/gate/verify-token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${o.apiKey}` },
      body: JSON.stringify({ token, action: doing, spend: true, context: { audience: o.audience, ...(o.onBehalfOf !== undefined ? { on_behalf_of: o.onBehalfOf } : {}), ...(o.agentId !== undefined ? { agent_id: o.agentId } : {}) } }),
      redirect: 'error',
      signal: AbortSignal.timeout(o.timeoutMs ?? 15_000),
    });
    const a = (await res.json().catch(() => null)) as { valid?: unknown; spent?: unknown; refusal?: unknown; detail?: unknown; decision_id?: unknown; payment?: { payment_id?: unknown; rail_idempotency_key?: unknown }; error?: { code?: unknown } } | null;
    // A conflict with a change in flight: nothing was spent, and the answer says so.
    if (res.status === 503 && a?.error?.code === 'spend_busy') return stop('spend_busy', 'What the token rests on was changing. Nothing was spent.', true);
    if (res.status !== 200 || !a) return stop('spend_unanswered', `The gate answered ${res.status}. Whether the token was spent is not known.`);
    if (a.valid !== true || a.spent !== true) return stop(typeof a.refusal === 'string' ? a.refusal : 'refused', typeof a.detail === 'string' ? a.detail : 'The gate refused the spend.');
    const pay = a.payment;
    if (!pay || typeof pay.payment_id !== 'string' || typeof pay.rail_idempotency_key !== 'string' || !/^[0-9a-f]{64}$/.test(pay.rail_idempotency_key)) return stop('no_payment_record', 'The token was spent, and the answer names no payment record.');
    if (a.decision_id !== local.claims.decision_id) return stop('answer_mismatch', 'The answer is about another decision.');
    return { proceed: true, payment_id: pay.payment_id, rail_idempotency_key: pay.rail_idempotency_key, decision_id: local.claims.decision_id };
  } catch (e) {
    return stop('spend_unanswered', `No answer that can be used: ${e instanceof Error ? e.message.slice(0, 160) : 'unknown error'}. Whether the token was spent is not known.`);
  }
}
