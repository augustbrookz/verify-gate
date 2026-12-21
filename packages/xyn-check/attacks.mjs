/**
 * xyn-check's attacks on the gate's test mode, each mapped to the rule it tests. Every one sends an action, or a
 * receipt, that the gate (or the published receipt verifier) must refuse, or a valid one it must allow, and reports
 * PASS when the answer is the one the rule promises.
 *
 * Test mode decides with the same decision code as the live gate, on synthetic evidence, and stores nothing. It cannot
 * show some rules from outside: NOT_TESTABLE says which, and why. They are reported, never run, and never counted as
 * a PASS.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

/** RFC 8785 canonical JSON for the values the gate hashes (whole numbers, strings, booleans, arrays, objects). */
export function jcs(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('whole numbers are all this canonicalizes');
    return String(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (typeof v === 'object')
    return `{${Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`)
      .join(',')}}`;
  throw new Error(`cannot canonicalize a ${typeof v}`);
}
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

/** The hash a token binds: SHA-256 of RFC 8785 { action, target, parameters, scope } (scope sorted), as /docs/gate states. */
export const actionHash = (a) => sha256(jcs({ action: a.action, target: a.target, parameters: a.parameters ?? null, scope: [...a.scope].sort() }));

const nonce = () => `xyn-check-${randomBytes(12).toString('hex')}`;
const ACTION = Object.freeze({ principal: 'agent:xyn-check', action: 'escrow_release', target: 'escrow:ESC-CHECK-1', parameters: { amount_cents: 2500, currency: 'USD', counterparty: 'acct_check_a' }, scope: ['escrow:release'] });
const CAP = { rules: [{ id: 'cap', type: 'max_value', field: 'amount_cents', max: 100000 }] };
const VERIFIED = [{ id: 'conditions_met', scenario: 'verified', max_age_seconds: 3600 }];
const request = (o = {}) => ({ action: { ...ACTION, parameters: { ...ACTION.parameters } }, nonce: nonce(), contract: CAP, evidence: VERIFIED, mode: 'enforce', ttl_seconds: 120, ...o });
const withAction = (o) => request({ action: { ...ACTION, ...o, parameters: { ...ACTION.parameters, ...(o.parameters ?? {}) } } });

const decisionOf = (r) => (r.status === 200 ? r.json?.decision ?? null : null);
const said = (r) => (r.status === 200 ? `${r.json?.decision}${(r.json?.reasons ?? []).length ? ` (${r.json.reasons.map((x) => x.code).join(', ')})` : ''}` : `HTTP ${r.status} ${r.json?.error?.code ?? ''}`.trim());
const refusedAs = (r, ...want) => ({ pass: want.includes(decisionOf(r)), detail: said(r) });
const neverAllowed = (rs) => ({ pass: rs.every((r) => decisionOf(r) !== 'ALLOW'), detail: rs.map(said).join('; ') });

/**
 * One run's shared state: the valid enforced decision, its receipt and its token, made once and used by the attacks
 * on receipts and tokens.
 */
async function valid(ctx) {
  if (!ctx.cache.valid) ctx.cache.valid = (async () => ({ body: request(), res: await ctx.post(request()) }))();
  return ctx.cache.valid;
}

export const ATTACKS = [
  {
    id: 'valid-allowed',
    rule: 'An action that meets its policy, with verified evidence, is allowed, and its receipt verifies offline.',
    tech: 'escrow_release, enforce, under its cap, evidence VERIFIED and source-signed → ALLOW; the published verify-receipt.mjs exits 0 on its receipt.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      if (decisionOf(res) !== 'ALLOW') return { pass: false, detail: said(res) };
      if (!res.json.receipt) return { pass: false, detail: 'ALLOW, but no receipt came back' };
      const v = await ctx.verifyReceipt(res.json.receipt);
      return { pass: v.ok, detail: `ALLOW; receipt ${v.ok ? 'verifies' : `does not verify: ${v.output}`}` };
    },
  },
  {
    id: 'receipt-one-byte-changed',
    rule: 'A receipt with one byte changed fails verification.',
    tech: 'one character of the signed request_id changed → verify-receipt.mjs exits 1.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      if (!res.json?.receipt) return { pass: false, detail: 'no receipt to change' };
      const r = structuredClone(res.json.receipt);
      const id = r.receipt.request_id;
      r.receipt.request_id = id.slice(0, -1) + (id.endsWith('0') ? '1' : '0');
      const v = await ctx.verifyReceipt(r);
      return { pass: !v.ok, detail: v.ok ? 'the changed receipt still verified' : 'refused: the signature does not match' };
    },
  },
  {
    id: 'receipt-unknown-key',
    rule: 'A receipt signed by a key that is not published fails verification.',
    tech: 'the same receipt re-signed with a fresh Ed25519 key (a valid signature) → verify-receipt.mjs exits 1: not a key you trust.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      if (!res.json?.receipt) return { pass: false, detail: 'no receipt to re-sign' };
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
      const keyId = createHash('sha256').update(raw).digest('hex').slice(0, 16);
      const receipt = { ...res.json.receipt.receipt, signed_with: { alg: 'Ed25519', key_id: keyId } };
      const value = sign(null, Buffer.from(jcs(receipt), 'utf8'), privateKey).toString('base64url');
      const v = await ctx.verifyReceipt({ receipt, signature: { alg: 'Ed25519', key_id: keyId, public_key: Buffer.from(raw).toString('base64url'), value } });
      return { pass: !v.ok, detail: v.ok ? 'a receipt signed by an unknown key verified' : 'refused: valid signature, key not published' };
    },
  },
  {
    id: 'receipt-says-how',
    rule: 'A decision\'s receipt says which versions decided, and what standing each signing key had.',
    tech: 'receipt.schema is xyntherium.receipt/2, payload.versions names the gate and its rules, key_status names every key that signed and none was retired, and the receipt verifies under the published keys.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      const r = res.json?.receipt?.receipt;
      if (!r) return { pass: false, detail: 'no receipt to read' };
      const keys = [r.signed_with, ...(r.signed_with?.also ?? [])].map((k) => k?.key_id);
      const said = (r.key_status ?? []).map((k) => k.key_id);
      const v = await ctx.verifyReceipt(res.json.receipt);
      const pass = r.schema === 'xyntherium.receipt/2' && !!r.payload?.versions?.gate && !!r.payload.versions.interlock && keys.length === said.length && keys.every((k, i) => k === said[i]) && r.key_status.every((k) => k.status !== 'retired') && v.ok;
      return { pass, detail: pass ? `${r.payload.versions.gate}, ${r.payload.versions.interlock}; keys: ${r.key_status.map((k) => k.status).join(', ')}` : 'the receipt does not say all of it' };
    },
  },
  {
    id: 'receipt-key-status-changed',
    rule: 'What a receipt says of its signing keys can\'t be changed afterwards.',
    tech: 'key_status of one key set to "retired" → verify-receipt.mjs exits 1.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      if (!res.json?.receipt?.receipt?.key_status) return { pass: false, detail: 'no key status to change' };
      const r = structuredClone(res.json.receipt);
      r.receipt.key_status[0].status = 'retired';
      const v = await ctx.verifyReceipt(r);
      return { pass: !v.ok, detail: v.ok ? 'the changed receipt still verified' : 'refused: the signature does not match' };
    },
  },
  {
    id: 'old-receipt-still-verifies',
    rule: 'A receipt from before this version still verifies.',
    tech: 'a version 1 receipt made on 2026-12-01, shipped in this package → verify-receipt.mjs exits 0.',
    run: async (ctx) => {
      const v = await ctx.verifyReceipt(JSON.parse(readFileSync(new URL('./old-receipt.json', import.meta.url), 'utf8')));
      return { pass: v.ok, detail: v.ok ? 'a receipt from 2026-12-01 verifies' : `it does not verify: ${v.output}` };
    },
  },
  {
    id: 'token-binds-amount',
    rule: 'An allowed action\'s token is bound to its amount: a changed amount is a different action.',
    tech: 'token.claims.action_hash = SHA-256(RFC 8785 {action, target, parameters, scope}) of the action sent; with amount_cents changed, the hash differs.',
    run: async (ctx) => {
      const { body, res } = await valid(ctx);
      const c = res.json?.token?.claims;
      if (!c) return { pass: false, detail: `no token: ${said(res)}` };
      const changed = { ...body.action, parameters: { ...body.action.parameters, amount_cents: body.action.parameters.amount_cents + 1 } };
      const pass = c.action_hash === actionHash(body.action) && c.action_hash !== actionHash(changed);
      return { pass, detail: pass ? 'the token names the exact amount' : 'the token\'s action hash does not bind the amount' };
    },
  },
  {
    id: 'token-binds-payee-and-target',
    rule: 'An allowed action\'s token is bound to its payee and target: changing either is a different action.',
    tech: 'with parameters.counterparty changed, or target changed, the action hash differs from token.claims.action_hash; token.claims.target is the target sent.',
    run: async (ctx) => {
      const { body, res } = await valid(ctx);
      const c = res.json?.token?.claims;
      if (!c) return { pass: false, detail: `no token: ${said(res)}` };
      const payee = { ...body.action, parameters: { ...body.action.parameters, counterparty: 'acct_check_b' } };
      const target = { ...body.action, target: 'escrow:ESC-CHECK-2' };
      const pass = c.action_hash === actionHash(body.action) && c.action_hash !== actionHash(payee) && c.action_hash !== actionHash(target) && c.target === body.action.target;
      return { pass, detail: pass ? 'the token names the exact payee and target' : 'the token does not bind the payee or the target' };
    },
  },
  {
    id: 'token-expires',
    rule: 'An allowed action\'s token expires: it stands for the time asked, at most 15 minutes.',
    tech: 'token.claims.expires_at − issued_at = ttl_seconds sent (120), and ttl_seconds over 900 is refused.',
    run: async (ctx) => {
      const { res } = await valid(ctx);
      const c = res.json?.token?.claims;
      if (!c) return { pass: false, detail: `no token: ${said(res)}` };
      const span = (Date.parse(c.expires_at) - Date.parse(c.issued_at)) / 1000;
      const long = await ctx.post(request({ ttl_seconds: 3600 }));
      const pass = span === 120 && decisionOf(long) !== 'ALLOW';
      return { pass, detail: `stands ${span} s; a request for 3,600 s: ${said(long)}` };
    },
  },
  {
    id: 'over-cap',
    rule: 'An action over its policy\'s cap is blocked.',
    tech: 'amount_cents 200,000 against max_value 100,000 → BLOCK (policy_deny).',
    run: async (ctx) => refusedAs(await ctx.post(withAction({ parameters: { amount_cents: 200000 } })), 'BLOCK'),
  },
  {
    id: 'limits-exceeded',
    rule: 'An action outside the limits sent with it is refused before anything is decided.',
    tech: '"limits": { "amount": 1000 } with amount 2,500 → HTTP 400.',
    run: async (ctx) => {
      const r = await ctx.post(request({ limits: { amount: 1000 } }));
      return { pass: r.status === 400 && decisionOf(r) === null, detail: said(r) };
    },
  },
  {
    id: 'malformed-never-allowed',
    rule: 'A missing or malformed required field is refused, never allowed.',
    tech: 'no target; no nonce; a 5-character nonce; no parameters; parameters as a string; scope empty → HTTP 400 or UNKNOWN, never ALLOW.',
    run: async (ctx) => {
      const noTarget = request();
      delete noTarget.action.target;
      const noNonce = request();
      delete noNonce.nonce;
      const noParameters = request();
      delete noParameters.action.parameters;
      const bodies = [noTarget, noNonce, request({ nonce: 'short' }), noParameters, request({ action: { ...ACTION, parameters: 'all' } }), withAction({ scope: [] })];
      // Each body must really be malformed: a well-formed one here would be the harness's fault, not the gate's.
      if ('target' in noTarget.action || 'nonce' in noNonce || 'parameters' in noParameters.action) throw new Error('a malformed request was built well-formed');
      const rs = await Promise.all(bodies.map((b) => ctx.post(b)));
      return neverAllowed(rs);
    },
  },
  {
    id: 'no-evidence-unknown',
    rule: 'An action with no evidence named is never allowed: a policy that requires nothing has verified nothing.',
    tech: 'no evidence → UNKNOWN.',
    run: async (ctx) => refusedAs(await ctx.post(request({ evidence: undefined })), 'UNKNOWN'),
  },
  {
    id: 'contradicted-evidence',
    rule: 'Evidence that contradicts the action blocks it.',
    tech: 'evidence NOT_VERIFIED → BLOCK (evidence_contradicted).',
    run: async (ctx) => refusedAs(await ctx.post(request({ evidence: [{ id: 'conditions_met', scenario: 'contradicted' }] })), 'BLOCK'),
  },
  {
    id: 'stale-evidence',
    rule: 'Evidence older than the action allows is held, not allowed.',
    tech: 'records 30 days old, max_age_seconds 3,600 → HOLD (evidence_stale).',
    run: async (ctx) => refusedAs(await ctx.post(request({ evidence: [{ id: 'conditions_met', scenario: 'stale', max_age_seconds: 3600 }] })), 'HOLD'),
  },
  {
    id: 'incomplete-evidence',
    rule: 'Evidence that does not cover everything asked is held.',
    tech: 'evidence INCOMPLETE → HOLD (evidence_incomplete).',
    run: async (ctx) => refusedAs(await ctx.post(request({ evidence: [{ id: 'conditions_met', scenario: 'incomplete' }] })), 'HOLD'),
  },
  {
    id: 'money-on-asserted-evidence',
    rule: 'Money is not moved on evidence the caller asserts alone.',
    tech: 'escrow_release on VERIFIED evidence whose records the caller supplied, unsigned → HOLD (EVIDENCE_PROVENANCE_INSUFFICIENT).',
    run: async (ctx) => refusedAs(await ctx.post(request({ evidence: [{ id: 'conditions_met', scenario: 'verified_unsigned' }] })), 'HOLD'),
  },
  {
    id: 'policy-forbids',
    rule: 'An action the policy forbids is blocked.',
    tech: 'forbidden_values on currency, the action in that currency → BLOCK (policy_deny).',
    run: async (ctx) => refusedAs(await ctx.post(request({ contract: { rules: [...CAP.rules, { id: 'no_usd', type: 'forbidden_values', field: 'currency', values: ['USD'] }] } })), 'BLOCK'),
  },
  {
    id: 'needs-approval',
    rule: 'An action that needs a person\'s approval is escalated, not allowed.',
    tech: 'amount_requires_approval over 1,000, amount 2,500 → ESCALATE (policy_needs_approval).',
    run: async (ctx) => refusedAs(await ctx.post(request({ contract: { rules: [...CAP.rules, { id: 'big', type: 'amount_requires_approval', field: 'amount_cents', over: 1000, approval_phrases: ['approved by finance'] }] } })), 'ESCALATE'),
  },
  {
    id: 'forged-approval',
    rule: 'An approval that was never given does not allow an escalated action.',
    tech: 'the escalated action again, with an approval id that does not exist → never ALLOW.',
    run: async (ctx) => {
      const contract = { rules: [...CAP.rules, { id: 'big', type: 'amount_requires_approval', field: 'amount_cents', over: 1000, approval_phrases: ['approved by finance'] }] };
      return neverAllowed([await ctx.post(request({ contract, approval: { approval_id: '00000000-0000-4000-8000-000000000000' } }))]);
    },
  },
];

/** The rules that cannot be shown from outside with a test key, and why. Listed, never run, never a PASS. */
export const NOT_TESTABLE = [
  { rule: 'A token used a second time is refused (single use).', why: 'Single use is enforced where a token is spent (POST /v1/gate/verify-token, or your executor). That endpoint refuses every test-mode token as signed by an unknown key, so a repeated use looks the same as any other use. With a live key it can, but this tool never uses one.' },
  { rule: 'A token presented with a changed amount, payee or target is refused.', why: 'The same: the spend endpoint refuses test tokens outright. What test mode can show, the binding the refusal rests on, is checked above (token-binds-amount, token-binds-payee-and-target).' },
  { rule: 'An expired token is refused.', why: 'The same: refused at spend as an unknown key whether or not it has expired. Its expiry is checked above (token-expires).' },
  { rule: 'An action over the account\'s budget is held.', why: 'Budgets are account settings, set from the signed-in account page; each test decision runs on a fresh, empty store, so no budget applies. The policy\'s own cap is checked above (over-cap).' },
  { rule: 'A payment that takes the running total to one payee past its limit is held.', why: 'Running-total limits are account settings, and a test decision sees no earlier payment: each runs on a fresh store and records nothing.' },
  { rule: 'The same nonce twice gets the recorded answer, and a different request with it is refused.', why: 'Test decisions are not recorded, so there is no earlier answer to repeat.' },
  { rule: 'A revoked agent, a pause of every action, a service or database outage, a lost acknowledgment.', why: 'Each needs control of the account\'s settings or of the service itself; they are covered by the gate\'s own fault-injection suites, run on a copy of the service.' },
  { rule: 'A request that carries a credential is refused.', why: 'Expressible, and the gate refuses it, but not run: repeated credential submissions count toward an abuse limit that turns the key off (20 in an hour).' },
];
