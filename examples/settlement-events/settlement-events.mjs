/**
 * Settlement events, from your own systems to Xyntherium's gate. You run this; we never see a bank, card or wallet credential.
 *
 *   fromStripe(event)          one Stripe webhook event (refunds and payouts) as a settlement event, or null to ignore it
 *   fromRecord(record, map)    one row or JSON object from your bank, by your own column names
 *   parseCsv(text)             a statement file as records for fromRecord
 *   sendEvent(event, options)  signed with your event key and sent; retried on a network failure or a 5xx
 *   stripeForwarder(options)   a (rawBody, signatureHeader) handler for your webhook route
 *
 * An event says what the rail did. It never allows a payment. A payment no decision covers counts against your limits at
 * once and is reported to you. Nothing here guesses: a status, currency or amount it doesn't know is an error, so a row is
 * never skipped in silence. Node 18 or later, no dependencies. The Python version beside it gives the same answers.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Decimal places per currency, as the gate has them (ISO 4217; USDC and EURC by their token contracts). */
export const MINOR_UNITS = {
  USD: 2, EUR: 2, GBP: 2, CAD: 2, AUD: 2, NZD: 2, CHF: 2, SEK: 2, NOK: 2, DKK: 2, PLN: 2, CZK: 2, HUF: 2, RON: 2,
  SGD: 2, HKD: 2, CNY: 2, INR: 2, MXN: 2, BRL: 2, ZAR: 2, ILS: 2, AED: 2, SAR: 2, TRY: 2, PHP: 2, THB: 2, MYR: 2,
  IDR: 2, NGN: 2, KES: 2, EGP: 2, COP: 2, ARS: 2, PEN: 2,
  JPY: 0, KRW: 0, VND: 0, CLP: 0, ISK: 0, UGX: 0,
  KWD: 3, BHD: 3, OMR: 3, JOD: 3, TND: 3,
  USDC: 6, EURC: 6,
};
/** A later state of one payment carries a higher version, so events that arrive out of order still end in the right place. */
export const VERSION = { SUBMITTED: 1, SETTLED: 2, FAILED: 3, RETURNED: 4 };

export class MappingError extends Error {}
const fail = (message) => {
  throw new MappingError(message);
};
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/** "1,234.50" in USD is "123450". Exact: digits only, no floating point. More decimals than the currency has is an error. */
export function toMinor(amount, currency, decimal = '.') {
  if (!has(MINOR_UNITS, currency)) fail(`currency ${JSON.stringify(currency)} is not one the gate knows`);
  const group = decimal === ',' ? '.' : ',';
  const s = String(amount).trim();
  const m = new RegExp(`^([0-9]+|[0-9]{1,3}(?:\\${group}[0-9]{3})+)(?:\\${decimal}([0-9]+))?$`).exec(s);
  if (!m) fail(`amount ${JSON.stringify(s)} is not a plain amount above zero`);
  const units = MINOR_UNITS[currency];
  const fraction = (m[2] ?? '').replace(/0+$/, '');
  if (fraction.length > units) fail(`amount ${JSON.stringify(s)} has more decimals than ${currency} has`);
  return (m[1].split(group).join('') + fraction.padEnd(units, '0')).replace(/^0+(?=[0-9])/, '');
}

/** Date.parse reads February 30 as March 2, and 24:00 as the next day. Neither is a time a bank reports. */
const realDay = (iso) => new Date(`${iso.slice(0, 10)}T00:00:00Z`).toISOString().startsWith(iso.slice(0, 10)) && iso.slice(11, 13) !== '24';

/** When it happened, with a zone. A date alone is read as midnight UTC. */
function when(v) {
  const s = String(v ?? '').trim();
  const iso = /^\d{4}-\d{2}-\d{2}$/.test(s) ? `${s}T00:00:00Z` : s;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(iso) || Number.isNaN(Date.parse(iso)) || !realDay(iso)) fail(`time ${JSON.stringify(s)} needs to be YYYY-MM-DD, or ISO 8601 with a zone`);
  return iso;
}

// --- Stripe ---------------------------------------------------------------------------------------------------------

/**
 * Stripe's amounts are in its own minor units. ISK and UGX have no decimals, and Stripe still sends them times 100. Its
 * currency page doesn't say how three-decimal currencies are sent, so those are refused here rather than guessed at.
 * https://docs.stripe.com/currencies (read 2026-12-15)
 */
function stripeMinor(amount, currency) {
  if (!Number.isSafeInteger(amount) || amount < 0) fail('the Stripe amount is not a whole number');
  if (!has(MINOR_UNITS, currency)) fail(`currency ${JSON.stringify(currency)} is not one the gate knows`);
  if (MINOR_UNITS[currency] === 3) fail(`${currency} has three decimals: map its amount yourself`);
  if (currency !== 'ISK' && currency !== 'UGX') return String(amount);
  if (amount % 100 !== 0) fail(`a ${currency} amount from Stripe is a multiple of 100`);
  return String(amount / 100);
}

const REFUND = { pending: 'SUBMITTED', requires_action: 'SUBMITTED', succeeded: 'SETTLED', failed: 'FAILED', canceled: 'FAILED' };
const PAYOUT = { pending: 'SUBMITTED', in_transit: 'SUBMITTED', paid: 'SETTLED', failed: 'FAILED', canceled: 'FAILED' };

/**
 * refund.* and payout.* events. Put these in the object's metadata when you create it, so the event finds its decision:
 * xyn_decision_id, xyn_payment_id, xyn_payee, xyn_reference. One made without them (by hand, in the dashboard) is still
 * sent, under a payee named after the charge or bank account: those are the payments that went around the gate.
 */
export function fromStripe(event) {
  const [kind, what] = String(event?.type ?? '').split('.');
  const states = kind === 'refund' ? REFUND : kind === 'payout' ? PAYOUT : null;
  const o = event?.data?.object;
  if (!states || what === 'reconciliation_completed') return null;
  // An update that didn't change the status says nothing new about the money.
  if (what === 'updated' && !has(event.data.previous_attributes ?? {}, 'status')) return null;
  if (!o || typeof o.id !== 'string' || !has(states, o.status)) fail(`Stripe ${kind} status ${JSON.stringify(o?.status ?? null)} is not one this knows`);
  if (!Number.isSafeInteger(event.created)) fail('the Stripe event has no created time');
  const currency = String(o.currency).toUpperCase();
  const amount = stripeMinor(o.amount, currency);
  const md = o.metadata ?? {};
  const state = states[o.status];
  return {
    rail: kind === 'refund' ? 'card_psp' : 'bank_payout',
    provider: 'stripe',
    provider_payment_id: o.id,
    version: VERSION[state],
    state,
    currency,
    amount_minor: amount,
    occurred_at: new Date(event.created * 1000).toISOString().replace('.000Z', 'Z'),
    payee: md.xyn_payee || `stripe:${(kind === 'refund' ? o.charge || o.payment_intent : o.destination) || o.id}`,
    ...(md.xyn_reference ? { reference: md.xyn_reference } : {}),
    ...(md.xyn_decision_id ? { decision_id: md.xyn_decision_id } : {}),
    ...(md.xyn_payment_id ? { payment_id: md.xyn_payment_id } : {}),
  };
}

/** Whether Stripe signed these exact bytes in the last five minutes. https://docs.stripe.com/webhooks */
export function stripeSigned(rawBody, header, secret, now = Date.now()) {
  const parts = String(header ?? '').split(',').map((p) => [p.slice(0, p.indexOf('=')).trim(), p.slice(p.indexOf('=') + 1).trim()]);
  const t = parts.find(([k]) => k === 't')?.[1];
  if (!secret || !t || !/^[0-9]+$/.test(t) || Math.abs(now / 1000 - Number(t)) > 300) return false;
  const want = createHmac('sha256', secret).update(`${t}.`).update(rawBody).digest();
  return parts.some(([k, v]) => k === 'v1' && /^[0-9a-f]{64}$/.test(v) && timingSafeEqual(Buffer.from(v, 'hex'), want));
}

/**
 * Your webhook route calls this with the raw body and the Stripe-Signature header, and answers Stripe with the status it
 * gives. 200 also for an event the gate refused for good, because Stripe sending it again can't help: log `problem`.
 */
export function stripeForwarder({ webhookSecret, ...send }) {
  return async (rawBody, signatureHeader) => {
    if (!stripeSigned(rawBody, signatureHeader, webhookSecret, send.now?.())) return { status: 400, problem: 'not signed by Stripe' };
    let event;
    try {
      event = fromStripe(JSON.parse(rawBody));
    } catch (e) {
      // 500: Stripe keeps the event and shows it as failing, so a payment we couldn't read isn't lost.
      return { status: 500, problem: e instanceof MappingError ? e.message : 'the body is not JSON' };
    }
    if (!event) return { status: 200, ignored: true };
    const r = await sendEvent(event, send);
    if (r.ok) return { status: 200, outcome: r.outcome };
    return { status: r.retry ? 503 : 200, problem: `${r.code}: ${r.message}` };
  };
}

// --- banks and anything else ----------------------------------------------------------------------------------------

/** "payment.amount.value" in an object; a CSV column whose name has dots is found first. */
const at = (record, path) => (has(record, path) ? record[path] : path.split('.').reduce((o, k) => (o !== null && typeof o === 'object' && has(o, k) ? o[k] : undefined), record));

/**
 * map: {
 *   rail, provider,                                 the same for every record
 *   fields: { provider_payment_id, amount, currency, status, occurred_at, payee, reference?, decision_id?, payment_id? },
 *                                                   where each is in your record. `currency` may instead be fixed: map.currency
 *   states: { "Booked": "SETTLED", "Returned": "RETURNED" },      every status your bank uses. null: leave the record out
 *   decimal: "."                                    or "," for 1.234,50
 * }
 */
export function fromRecord(record, map) {
  const get = (name) => (map.fields[name] === undefined ? undefined : at(record, map.fields[name]));
  const need = (name) => {
    const v = get(name);
    if (v === undefined || v === null || String(v).trim() === '') fail(`${name} (${JSON.stringify(map.fields[name] ?? null)}) is empty`);
    return String(v).trim();
  };
  const status = need('status');
  if (!has(map.states, status)) fail(`status ${JSON.stringify(status)} is not in your map`);
  const state = map.states[status];
  if (state === null) return null;
  if (!has(VERSION, state)) fail(`your map gives ${JSON.stringify(status)} the state ${JSON.stringify(state)}, which is not one of ${Object.keys(VERSION).join(', ')}`);
  const currency = (map.currency ?? need('currency')).toUpperCase();
  const optional = (name) => (String(get(name) ?? '').trim() ? { [name]: String(get(name)).trim() } : {});
  return {
    rail: map.rail,
    provider: map.provider,
    provider_payment_id: need('provider_payment_id'),
    version: VERSION[state],
    state,
    currency,
    amount_minor: toMinor(need('amount'), currency, map.decimal ?? '.'),
    occurred_at: when(need('occurred_at')),
    payee: need('payee'),
    ...optional('reference'),
    ...optional('decision_id'),
    ...optional('payment_id'),
  };
}

/** RFC 4180: quoted fields, doubled quotes, commas and line breaks inside quotes. The first row names the columns. */
export function parseCsv(text, delimiter = ',') {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  const s = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c !== '"') field += c;
      else if (s[i + 1] === '"') {
        field += '"';
        i++;
      } else quoted = false;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === delimiter) {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  if (quoted) fail('the file ends inside a quoted field');
  if (field !== '' || row.length) rows.push([...row, field]);
  const [head, ...body] = rows.filter((r) => r.length > 1 || r[0].trim() !== '');
  if (!head) return [];
  const names = head.map((h) => h.trim());
  if (new Set(names).size !== names.length) fail('two columns have the same name');
  return body.map((r, i) => {
    if (r.length !== names.length) fail(`row ${i + 2} has ${r.length} fields, and the header has ${names.length}`);
    return Object.fromEntries(names.map((n, j) => [n, r[j]]));
  });
}

// --- sending --------------------------------------------------------------------------------------------------------

/** v1= the HMAC-SHA256 of "<timestamp>.<body>" under your event key's secret. */
export const signEvent = (secret, timestamp, body) => `v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex')}`;

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * { ok: true, outcome } or { ok: false, retry, code, message }. Sending the same event twice changes nothing. `retry`:
 * nothing was recorded as far as we know, so keep the event and send it again.
 */
export async function sendEvent(event, { keyId, secret, url = 'https://www.xyntherium.com/v1/exposure/events', fetch: f = fetch, now = Date.now, attempts = 3, pause = 500, timeoutMs = 10_000 }) {
  const body = JSON.stringify(event);
  let last = { ok: false, retry: true, code: 'network', message: 'the gate could not be reached' };
  for (let i = 0; i < attempts; i++) {
    if (i) await wait(pause * 2 ** (i - 1));
    const timestamp = String(Math.floor(now() / 1000));
    try {
      const r = await f(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers: { 'content-type': 'application/json', 'xyn-event-key': keyId, 'xyn-event-timestamp': timestamp, 'xyn-event-signature': signEvent(secret, timestamp, body) }, body });
      const b = await r.json().catch(() => null);
      if (r.status === 200 && typeof b?.outcome === 'string') return { ok: true, outcome: b.outcome, finding: b.finding ?? null, payment_id: b.payment_id ?? null };
      last = { ok: false, retry: r.status >= 500 || r.status === 429 || r.status === 200, code: b?.error?.code ?? `http_${r.status}`, message: b?.error?.message ?? 'the gate’s answer could not be read' };
      if (!last.retry) return last;
    } catch {
      last = { ok: false, retry: true, code: 'network', message: 'the gate could not be reached' };
    }
  }
  return last;
}
