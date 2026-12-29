/**
 * A payout service behind the guard (reference). One endpoint; the rail's credential lives in this process and nowhere
 * else. POST /payouts { token, action, payout } sends the payout only when the guard says proceed.
 *
 *   XYN_API_KEY=… RAIL_URL=… RAIL_KEY=… node server.mjs
 *
 * CORRECTED December 29, 2026. The version before (public since December 21) could say "not sent" of a payment the rail
 * had made, and "sent" of one it had not. If you copied it, read README.md in this folder.
 *
 * `sent` is true when the rail took the payment, false when nothing was sent, and null while nobody can say. On null,
 * look at the rail before you ask the gate for a new decision: this example keeps no record that could tell you.
 */
import { createServer } from 'node:http';

/** The token was used, or its time is over, or the gate's answer was lost: an earlier call with it may have paid. */
const MAYBE = new Set(['already_used', 'expired', 'spend_unanswered', 'nonce_unavailable', 'no_payment_record', 'answer_mismatch', 'epoch_changed', 'token_not_issued']);
const LOOK = 'The rail may have this payment. Look for it there. Ask the gate for a new decision only once you know it was not paid.';

/**
 * Guard, then send. `send` is your rail's client. It must pass the idempotency key on, and put the rail's answer in one
 * of these four words:
 *   { id, state: 'accepted' }  the rail has it          { id, state: 'settled' }  it is paid
 *   { id, state: 'failed' }    the rail had it, and it failed
 *   { id: null, state: 'refused' }  the rail says that it made nothing
 * Never guess. For a timeout, a server error or a word you don't know, throw: it is held as unknown.
 */
export function payoutHandler({ guard, send }) {
  return async (req, res) => {
    const answer = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.method !== 'POST' || req.url !== '/payouts') return answer(404, { error: 'not_found' });
    let body;
    try {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
    } catch {
      return answer(400, { error: 'bad_request' });
    }
    const g = await guard(body.token, body.payout, body.action);
    if (!g.proceed) {
      const maybe = !g.retry && MAYBE.has(g.reason);
      return answer(g.retry ? 503 : 409, { sent: maybe ? null : false, reason: g.reason, message: maybe ? `${g.detail} ${LOOK}` : g.detail, retry: g.retry });
    }
    // In production, record the authorization and an outbox row here, in one transaction, and let a worker send ("The outbox",
    // https://www.xyntherium.com/docs/gate): then a crash at any point still leads to one payment at most, and you know which.
    const { payment_id, rail_idempotency_key } = g;
    let r = null;
    try {
      r = await send(body.payout, rail_idempotency_key);
    } catch (e) {
      console.error(`payment ${payment_id}: the rail gave no answer (${e instanceof Error ? e.message : 'unknown error'})`);
    }
    if (r?.state === 'refused' && r.id === null) return answer(200, { sent: false, reason: 'refused_by_rail', payment_id, retry: false });
    if (typeof r?.id === 'string' && r.id && (r.state === 'accepted' || r.state === 'settled' || r.state === 'failed')) return answer(200, { sent: true, state: r.state, payment_id, provider_payment_id: r.id });
    // No answer, or one nobody knows. The payment may have been made: this is not "not sent", and not "sent".
    return answer(202, { sent: null, reason: 'no_answer', message: LOOK, payment_id, rail_idempotency_key });
  };
}

/** Your rail's own words, each beside the one it means here. A word that isn't listed is held as unknown. */
const WORDS = new Map([['accepted', 'accepted'], ['settled', 'settled'], ['failed', 'failed'], ['refused', 'refused']]);

export function railClient({ url, key, timeoutMs = 20_000 }) {
  return async (payout, idempotencyKey) => {
    const r = await fetch(url, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'idempotency-key': idempotencyKey, 'content-type': 'application/json' }, body: JSON.stringify(payout), redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
    if (!r.ok) throw new Error(`it answered ${r.status}`);
    const said = await r.json();
    const state = WORDS.get(said?.status);
    if (!state) throw new Error('it answered with a status this service does not know');
    return { id: state === 'refused' ? null : said.id, state };
  };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop())) {
  const { guardPayout } = await import('@xyntherium/gate-executor');
  const guard = (token, payout, action) => guardPayout(token, payout, { action, audience: process.env.XYN_AUDIENCE ?? 'payouts', apiKey: process.env.XYN_API_KEY });
  const send = railClient({ url: process.env.RAIL_URL, key: process.env.RAIL_KEY });
  createServer(payoutHandler({ guard, send })).listen(Number(process.env.PORT ?? 8080));
}
