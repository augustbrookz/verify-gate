/**
 * A payout service behind the guard (reference). One endpoint; the rail's credential lives in this process and nowhere
 * else. POST /payouts { token, action, payout } sends the payout only when the guard says proceed.
 *
 *   XYN_API_KEY=… RAIL_URL=… RAIL_KEY=… node server.mjs
 */
import { createServer } from 'node:http';

/** Guard, then send. `send` is your rail's client: it must pass the idempotency key on. */
export function payoutHandler({ guard, send }) {
  return async (req, res) => {
    const answer = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.method !== 'POST' || req.url !== '/payouts') return answer(404, { error: 'not_found' });
    let body;
    try {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      return answer(400, { error: 'bad_request' });
    }
    const g = await guard(body.token, body.payout, body.action);
    if (!g.proceed) return answer(g.retry ? 503 : 409, { sent: false, reason: g.reason });
    // In production, record the authorization and an outbox row here, in one transaction, and let a worker send
    // (packages/payout-guard-service/src/outbox.ts): then a crash at any point still leads to one payment.
    const sent = await send(body.payout, g.rail_idempotency_key);
    return answer(200, { sent: true, payment_id: g.payment_id, provider_payment_id: sent.id });
  };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop())) {
  const { guardPayout } = await import('@xyntherium/gate-executor');
  const guard = (token, payout, action) => guardPayout(token, payout, { action, audience: process.env.XYN_AUDIENCE ?? 'payouts', apiKey: process.env.XYN_API_KEY });
  const send = async (payout, key) => {
    const r = await fetch(process.env.RAIL_URL, { method: 'POST', headers: { authorization: `Bearer ${process.env.RAIL_KEY}`, 'idempotency-key': key, 'content-type': 'application/json' }, body: JSON.stringify(payout) });
    if (!r.ok) throw new Error(`rail answered ${r.status}`);
    return r.json();
  };
  createServer(payoutHandler({ guard, send })).listen(Number(process.env.PORT ?? 8080));
}
