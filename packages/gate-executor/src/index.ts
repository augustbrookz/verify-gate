/**
 * @xyntherium/gate-executor — check a gate token where the side effect happens.
 *
 * ENFORCEMENT HAPPENS HERE OR NOWHERE. A token checked only by the agent that asked for it enforces nothing:
 * the agent is the thing being checked. Run verifyToken() in the component that performs the action (the
 * service that moves the money, sends the email, writes the record), on the token AND on the action it is
 * about to perform, and refuse on any difference. Then report what happened with reconcile().
 *
 *   const r = await verifyToken(token, { principal, action, target, parameters, scope }, {
 *     audience: 'payments-executor',          // this executor's own name; a token for another is refused
 *     currentState: { 'escrow:7781': 12 },    // the version of each resource the token was approved against
 *     onBehalfOf: 'user-9',                   // when the token names a delegating user
 *     nonceStore: memoryNonceStore(),         // or remoteNonceStore({ apiKey }) across machines
 *   });
 *   if (!r.ok) refuse(r.refusal, r.detail);
 *
 * What it checks: both signatures (Ed25519 and ML-DSA-65, FIPS 204; both must verify, never either), the
 * times (60 s of clock skew), the audience, the caller key and delegating user when you say which you expect,
 * every part of the action (principal, action, target, parameters by hash, scope, and the action as a whole
 * by its canonical hash), the explicit limits, the state versions, and single use through your nonce store.
 *
 * Node 24 or later (native Ed25519 and ML-DSA through OpenSSL 3.5). No dependencies. The published keys are
 * built in; pass `keys` from https://www.xyntherium.com/v1/gate/token-keys to use others.
 */
import { createHash, createPublicKey, verify as nodeVerify } from 'node:crypto';

export const TOKEN_V2 = 'interlock-token-2';
/**
 * Version 4 (2026-12-20): what the gate issues now. A version 2 token that also names, inside its signed bytes, its signature
 * suite, what it pays (or null) and the authority it rests on (or null). Version 2 is still read, and names none of them.
 */
export const TOKEN_V4 = 'interlock-token-4';
/** Signature suites: a version 4 token names one, and every signature it lists is required. */
export const SUITES: Readonly<Record<string, readonly string[]>> = Object.freeze({ 'xyn-hybrid-ed25519-mldsa65/1': ['Ed25519', 'ML-DSA-65'], 'xyn-hybrid-ed25519-mldsa87/1': ['Ed25519', 'ML-DSA-87'] });
/** This executor's policy: the suites it accepts. A known suite that is not here is refused. */
export const ACCEPTED_SUITES: readonly string[] = Object.freeze(['xyn-hybrid-ed25519-mldsa65/1']);
/** What is wrong with the suite a token names, given the algorithms it names inside its signed bytes; or null. */
export function suiteProblem(suite: unknown, named: readonly unknown[], accepted: readonly string[] = ACCEPTED_SUITES): string | null {
  if (typeof suite !== 'string' || !suite) return 'it names no signature suite';
  const want = Object.prototype.hasOwnProperty.call(SUITES, suite) ? SUITES[suite] : null;
  if (!want) return `its signature suite "${suite.slice(0, 80)}" is not one this verifier knows`;
  if (!accepted.includes(suite)) return `its signature suite ${suite} is not one this verifier accepts (it accepts ${accepted.join(', ') || 'none'})`;
  if (named.length !== want.length || want.some((a, i) => named[i] !== a)) return `suite ${suite} requires ${want.join(' and ')}, and it names ${named.map((a) => String(a)).join(' and ') || 'nothing'}`;
  return null;
}
const HEX64 = /^[0-9a-f]{64}$/;
/** What is wrong with what a version 4 token says it pays and rests on; null when both are whole (each may be null). */
function claimsProblem(c: Record<string, any>): string | null { // eslint-disable-line @typescript-eslint/no-explicit-any
  const p = c.payment;
  if (p === undefined) return 'it does not say what it pays (payment), not even that it pays nothing';
  if (p !== null) {
    if (typeof p !== 'object' || Array.isArray(p)) return 'its payment cannot be read';
    if (typeof p.rail !== 'string' || !p.rail || typeof p.currency !== 'string' || !p.currency || typeof p.amount_minor !== 'string' || !/^[0-9]{1,38}$/.test(p.amount_minor) || !Number.isInteger(p.minor_units) || (p.provider !== null && typeof p.provider !== 'string')) return 'its payment does not name a rail, a currency and a whole amount';
    if (typeof p.payee_hash !== 'string' || !HEX64.test(p.payee_hash) || (p.routing_hash !== null && (typeof p.routing_hash !== 'string' || !HEX64.test(p.routing_hash))) || (p.reference_hash !== null && (typeof p.reference_hash !== 'string' || !HEX64.test(p.reference_hash)))) return 'its payment does not name the payee by hash';
    if (Object.keys(p).some((k) => !['rail', 'provider', 'currency', 'amount_minor', 'minor_units', 'payee_hash', 'routing_hash', 'reference_hash'].includes(k))) return 'its payment carries a field this version does not have';
  }
  const a = c.authority;
  if (a === undefined) return 'it does not say which authority it rests on (authority), not even that it rests on none';
  if (a !== null && (typeof a !== 'object' || Array.isArray(a) || (a.contract !== null && (typeof a.contract !== 'string' || !a.contract)) || !Array.isArray(a.blocks) || a.blocks.some((b: unknown) => typeof b !== 'string' || !b) || Object.keys(a).some((k) => !['contract', 'blocks'].includes(k)))) return 'its authority cannot be read';
  return null;
}
export const CLOCK_SKEW_SECONDS = 60;

export interface PublishedKey {
  key_id: string;
  public_key: string;
  since?: string;
  until?: string;
}
export interface TokenKeys {
  /** Ed25519 keys ("keys" at /v1/gate/token-keys). */
  ed25519: PublishedKey[];
  /** ML-DSA-65 keys ("pq_keys"). */
  mldsa: PublishedKey[];
}

/** The published keys, with the day each began signing and, once retired, the day it stopped. A token made outside them is refused. */
// keys:gate_token (written by scripts/keys-sync.mjs)
export const BUILT_IN_KEYS: TokenKeys = {
  ed25519: [{ key_id: 'dc95355a19862358', public_key: 'A66wvFUIpgdR-sKFZHi5QfQS8IILE9jeN6pwqKfGkC0', since: '2026-12-06' }],
  mldsa: [{ key_id: '419e6f9db1da129a', public_key: '4hVqMBVNJ9pqd-DKAwhNQFzqdy3CERYkG37U_8j27lfSPDJJuOCqhsBjFg1OcjI6Y-aEHoeReuZfW0xn3XOOEb1IgjKDlCCedvgP06iO-AXPgjHs8LGfn3J_lvnoRnH6IooKW3Jk5vnhXc82L7imFczQBsToEGwHwoFpmeAcY3sWfypdgxR0Fw-cQMB0iCr3haPiKOHUK-W2e66aw6R08utGUdan1BuzUvJfhVSz5GhJP3RlaVw0eIzmhjWAKweZo1x8m7sPA_G-6qvwnwLUhPPcMyRdR6GvZ4g3mNCqw7Nvr982Ogt1OF2mRn0sIgw21s_-Ep5tj-oq_ZEpAxQq7BgSaRPEDwts-6NJv8GQeDyTJqe9WI4LvO5Kfiu7h8ZfUfpf0CMXQozSuk5OQiX-pqu55D8DMdzx4IOCtOxJQisBanx0roowfIOlamVAvLbd8GU7nvsCQxKn9w_bw0K_F-cKl1-0AXsdzC0YSTkDsHZiWdslbdALSrCsnvO0jiV-8jmZRppwlo1K0IDHPaddOR6bNeYjHqX1kG4iC7D5gKMxJHwXhMcMpPhdzNVmixG-u6VPE3hOva35IkFrH0dQg4a82Pbb09pjM7AJ1TuEKlntshYogVDLbyFL2SpDO1dCRVqBzyv1fQ6eMXOzY0t_yvlxtnw_Twrcf6iWVGF9ybVlOSE3CjC0ucEYULFFR0bgs6rADInijj31ZPBNTQJNBpFw9xrLL900qEGtxtGU-XjS6m6gowntxr1rKppfbzCvpKFAUA7uaOHrTvBySiiSR62NypTeGFsaCulspVGXWzEc6pZiTeyTc9zlQsSAHnmffV0k3OQfjD6aFTNnlUP28zdNyINBcrUSKgzyroIHJAuLErMwaQcJtsc8hW3ozYqyhXk7wy4LLdX_9MdaKzLfwBv78gCWa5ifCPqtATcIe6sFlYMxpD6AzupSN0LukUqasG1-CDrrWCjiqAmfvxf2I7vTJLuAUn047xmym0GzNM8yAjSFpaV-3788l0Tx2dRG7cEYLv8BgdUHVLl4cZ46I8NDkSpv2p431Q5S6hMfHAWIr9TR7SH9J3G4pKi68xcjOJnfrHftfbD2XVxttzgeiCoyDTiZU9qXcNVOI3vLepgUnM8ZjzafDgEV8tzAd1IuAHidgP6Vx9-Mji3kPK9hGK4nsZUphfKvYcc0Fj3r0v2ZAhzyHuMjIbyJMqE4su7HQ9EPCQn6VGezDZOd-6USb99fD3UH8FW1H_K37pejbAyuFApNGbUw0bcLhxPPQDpSJkKTeLC9sOets8PlXuqjsxuuSu7w_EAUUKQ68lrUhfy8A26F3q700rNfXpTHeQ_zftDMdAZBmelUtEhA0wFxabz-G2WIsfIhCH1OfaEpiZWAxNueNGgsdVe4BaKueVN4ewGftIJzcvMOGexV9PozrrT4Wpi27hzbvZqmvvuWeyxdb95FnulX_neB5dXs9AJ0mgq1S8KXL9x4UI-MVwzR0tOPjEKSij95sWR1kEJaRKM_3Ktv3IWuSlpfNi2RGYD3g8UKDKTUaMCMuQ75iDN_D3Rg9Agn-9wQNFz12Kq8M1B2OliOL6N_R3ggTIFAg0pjsLbZy8dOnCcjuhO1LZoIxFt6b-2FIke_O-L2uaBFTA4Z-fIcm3GPmYryH7GdM9fNWGEMXez-G2n97Ajb1IFL9D8B-zj85F57vtAwp2jD6f3nevZq1ImffgDUGvZN7_Oc6w8RZsoxQeCQvw5G9G0ZpdNxyC6oGKSARpe0kH3YxNFHZTw7rbHKVW8cDnw8dbrHPj7VYB_WOwoMqZmEStgHXo_QYrs4Xup6iFEAsKjXNeffWhZMLde_DP0r0k6mTsT7mzd8ouw0mhSQvVbo1Kzyvk8n-0EyjWegTTiVYS3azxQg2vIf_VdlLf0VsYKNZ1MeJifyo3NVB9a74O-cI2xHRiW9AD2pwfIWUW8DPM4Lc6faUX2fvsfQWNXIgfXTIzTExWm540-SJbslCnrpX9row1D-lDiINnkdMOGovVg2eyUHCQ306MFc_vBjFNCFBO3-wnifDGmhVrg4_whO15Qld8qLbj3N8YBUREsYj5MTCkME2mNAdd1GCTdAEK3EfdHBSBm8398AUH9E56YEQM4qpG4s3t2n6x4s_lb7E2SY3qhuvIeQiKLzgKU8vuaoIaZR8oug4pctZB1ngle0ZAnQRWOhI_7h3ICR4K8U0GfU344xirhtttry50Y3koaNWaQuG8UskDtWFqrTP_G-gMViZcE5K7o6WxB_eB5C5U1wvLsYKCDiFVWhwZ_ACekR2wgzi2d5BJEp7IAgcm3Mv5htzi7w9uuwmgCAScdIv2ZrEX1k7V5n4YJY_bZhwi3yX3-cMeWwzNJRxq1zZOH4Pu4r7qKzPTqn0fVhuY4nYOYdLiz4Iauskh5YMc_xeNJ-fpRHJIiWHlkWSoks7qehQ0yfppeFTOnP2vDGvKFGzKyNhTopP8LafynV2aq7R77aipDzIT3Q7NiVLRHQNlEC8TCdWeYzzSnzzdjsIi9LWRI6gy1PqNL52Nidcvb9ADKfhHJ0Kl1_MUgUcqWxrERWQf7JwTiYoX3XasRmBWnbwkelTuE', since: '2026-12-08' }],
};
// end keys

export interface Action {
  principal: string;
  action: string;
  target: string;
  parameters: unknown;
  scope: string[];
}

export type Refusal =
  | 'malformed'
  | 'unknown_key'
  | 'bad_signature'
  | 'signature_missing'
  | 'expired'
  | 'not_yet_valid'
  | 'wrong_audience'
  | 'wrong_caller'
  | 'wrong_user'
  | 'wrong_principal'
  | 'wrong_action'
  | 'wrong_target'
  | 'parameters_differ'
  | 'out_of_scope'
  | 'action_differs'
  | 'over_limit'
  | 'state_unknown'
  | 'stale_state'
  | 'already_used'
  | 'nonce_unavailable'
  | 'wrong_destination'
  | 'pop_missing'
  | 'pop_invalid'
  | 'wrong_agent'
  | 'revocation_unchecked'
  | 'suite_refused';

export interface NonceStore {
  /** True when the nonce was fresh and is now spent; false when it was spent before. Throw when you cannot tell. */
  spend(nonce: string, expiresAt: Date, now: Date): Promise<boolean>;
}

export interface VerifyOptions {
  /** This executor's audience name. Required: a token for another executor is refused. */
  audience: string;
  /** The signature suites this executor accepts (its policy). ACCEPTED_SUITES unless named. */
  suites?: readonly string[];
  /** The API key id requests to this executor should come from, if you check it. */
  callerKey?: string;
  /** The user this executor acts for; required when the token names one. */
  onBehalfOf?: string;
  /**
   * The agent this executor is acting for, as you established it. When given, a token issued to another agent, or to
   * no agent, is refused: a token held by one agent never authorizes another agent's action.
   */
  agentId?: string;
  /** The current version of every resource the token is bound to. */
  currentState?: Record<string, string | number>;
  /** Where this executor is performing the action (a URI). Required when the token is bound to a destination. */
  destination?: string;
  /** Proof of possession, for a token bound to a holder key: the holder's public JWK and a compact JWS it signed over { jti, action_hash, iat }. */
  pop?: { jwk: Record<string, unknown>; proof: string };
  /** Spends the token. Without one the token is checked but NOT spent: it could be presented again. */
  nonceStore?: NonceStore;
  keys?: TokenKeys;
  now?: Date;
}

export type VerifyResult = { ok: true; claims: Record<string, any>; spent: boolean } | { ok: false; refusal: Refusal; detail: string }; // eslint-disable-line @typescript-eslint/no-explicit-any

/** RFC 8785 (JCS). */
export function jcs(v: unknown): string {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('not a finite number');
    return JSON.stringify(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .filter((k) => o[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${jcs(o[k])}`)
      .join(',')}}`;
  }
  throw new Error(`cannot canonicalize a ${typeof v}`);
}
export const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
export const b64u = (s: string): Buffer => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
export const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
export const MLDSA65_SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');

export const parametersHash = (p: unknown): string => sha256(jcs(p ?? null));
export const actionHash = (a: Pick<Action, 'action' | 'target' | 'parameters' | 'scope'>): string => sha256(jcs({ action: a.action, target: a.target, parameters: a.parameters ?? null, scope: [...a.scope].sort() }));
export const userHash = (user: string): string => sha256(`xyntherium-gate-user:${user}`);

export function sigOk(spki: Buffer, raw: Buffer, message: Buffer, sig: Buffer): boolean {
  try {
    return nodeVerify(null, message, createPublicKey({ key: Buffer.concat([spki, raw]), format: 'der', type: 'spki' }), sig);
  } catch {
    return false;
  }
}

/** Where `parameters` break `limits`, in words; null when within them. */
export function limitBreach(limits: Record<string, unknown> | null | undefined, parameters: unknown): string | null {
  if (!limits) return null;
  const p = parameters && typeof parameters === 'object' && !Array.isArray(parameters) ? (parameters as Record<string, unknown>) : {};
  for (const k of ['amount', 'quantity'] as const) {
    if (limits[k] === undefined) continue;
    if (typeof p[k] !== 'number' || !Number.isFinite(p[k] as number)) return `a limit on "${k}" is set, and the action carries no numeric "${k}"`;
    if ((p[k] as number) > (limits[k] as number)) return `"${k}" ${p[k]} is over the limit of ${limits[k]}`;
  }
  if (limits.currency !== undefined && p.currency !== limits.currency) return `"currency" is not the one allowed (${limits.currency})`;
  if (limits.destination !== undefined && p.destination !== limits.destination) return '"destination" is not the one allowed';
  return null;
}

/** Why a key can't have signed a token made at this time, or null. */
export function notThen(k: PublishedKey, at: string): string | null {
  const day = at.slice(0, 10);
  if (k.since && day < k.since) return `Key ${k.key_id} began signing on ${k.since}, and this token is from ${day}.`;
  if (k.until && day > k.until) return `Key ${k.key_id} stopped signing on ${k.until}, and this token is from ${day}.`;
  return null;
}
/** The keys in a published list: the key registry (/v1/keys), or the gate token keys (/v1/gate/token-keys). */
export function keysFrom(doc: unknown): TokenKeys {
  const d = doc as { schema?: string; keys?: unknown[]; pq_keys?: PublishedKey[]; ed25519?: PublishedKey[]; mldsa?: PublishedKey[] };
  if (d.schema !== 'xyntherium.keys/1') return { ed25519: (d.keys as PublishedKey[] | undefined) ?? d.ed25519 ?? [], mldsa: d.pq_keys ?? d.mldsa ?? [] };
  const of = (alg: string): PublishedKey[] =>
    (d.keys as { key_id: string; alg: string; use: string; public_key: string; valid_from: string; valid_to: string | null }[])
      .filter((k) => k.use === 'gate_token' && k.alg === alg)
      .map((k) => ({ key_id: k.key_id, public_key: k.public_key, since: k.valid_from, ...(k.valid_to ? { until: k.valid_to } : {}) }));
  return { ed25519: of('Ed25519'), mldsa: of('ML-DSA-65') };
}

const str = (x: unknown): x is string => typeof x === 'string' && x.length > 0;

/** Check a v2 token against the action you are about to perform, and spend it when you pass a nonce store. */
export async function verifyToken(token: unknown, doing: Action, opts: VerifyOptions): Promise<VerifyResult> {
  const now = opts.now ?? new Date();
  const keys = opts.keys ?? BUILT_IN_KEYS;
  const no = (refusal: Refusal, detail: string): VerifyResult => ({ ok: false, refusal, detail });
  if (!opts || !str(opts.audience)) return no('wrong_audience', 'Pass this executor’s own audience name: without it no token can be checked for the right executor.');
  if (!token || typeof token !== 'object') return no('malformed', 'The token is not an object.');
  const t = token as { claims?: Record<string, any>; signatures?: { alg?: string; key_id?: string; value?: string }[] }; // eslint-disable-line @typescript-eslint/no-explicit-any
  const c = t.claims;
  if (!c || typeof c !== 'object' || (c.v !== TOKEN_V2 && c.v !== TOKEN_V4)) return no('malformed', `The token is not a ${TOKEN_V2} or ${TOKEN_V4} token.`);
  for (const k of ['jti', 'nonce', 'action_hash', 'principal', 'action', 'target', 'parameters_hash', 'audience', 'decision_id', 'account', 'issued_at', 'expires_at']) if (!str(c[k])) return no('malformed', `The token's "${k}" is missing.`);
  if (!Array.isArray(c.scope) || !Array.isArray(c.post_conditions) || !Array.isArray(c.state) || !c.policy) return no('malformed', 'The token is missing its scope, policy, post-conditions or state bindings.');
  const sw = c.signed_with;
  if (!sw || sw.alg !== 'Ed25519' || !str(sw.key_id) || !Array.isArray(sw.also) || sw.also.length !== 1 || sw.also[0]?.alg !== 'ML-DSA-65' || !str(sw.also[0]?.key_id))
    return no('malformed', 'The token does not name its two signatures inside its signed bytes.');
  // Version 4 names its suite, its payment and its authority. Version 2 names none of them, and one that does is not what it says.
  if (c.v === TOKEN_V4) {
    const wrong = claimsProblem(c);
    if (wrong) return no('malformed', `The token is not whole: ${wrong}.`);
    const suite = suiteProblem(sw.suite, [sw.alg, ...sw.also.map((x: { alg?: unknown }) => x?.alg)], opts.suites ?? ACCEPTED_SUITES);
    if (suite) return no('suite_refused', `The token is refused for its signature suite: ${suite}.`);
  } else if (sw.suite !== undefined || c.payment !== undefined || c.authority !== undefined) return no('malformed', `A ${TOKEN_V2} token names no signature suite, payment or authority, and this one does.`);
  const sigs = Array.isArray(t.signatures) ? t.signatures : [];
  const ed = sigs.find((s) => s?.alg === 'Ed25519');
  const pq = sigs.find((s) => s?.alg === 'ML-DSA-65');
  if (!ed || !pq || !str(ed.value) || !str(pq.value)) return no('signature_missing', 'A v2 token carries an Ed25519 and an ML-DSA-65 signature; one is missing.');
  if (ed.key_id !== sw.key_id || pq.key_id !== sw.also[0].key_id) return no('bad_signature', 'A signature names a different key from the one the token was signed with.');
  const edKey = keys.ed25519.find((k) => k.key_id === sw.key_id);
  const pqKey = keys.mldsa.find((k) => k.key_id === sw.also[0].key_id);
  if (!edKey || !pqKey) return no('unknown_key', `The token was signed with a key this executor does not trust (${!edKey ? sw.key_id : sw.also[0].key_id}).`);
  const then = notThen(edKey, c.issued_at) ?? notThen(pqKey, c.issued_at);
  if (then) return no('unknown_key', then);
  const bytes = Buffer.from(jcs(c), 'utf8');
  if (!sigOk(ED25519_SPKI, b64u(edKey.public_key), bytes, b64u(ed.value))) return no('bad_signature', 'The Ed25519 signature does not match the claims.');
  if (!sigOk(MLDSA65_SPKI, b64u(pqKey.public_key), bytes, b64u(pq.value))) return no('bad_signature', 'The ML-DSA-65 signature does not match the claims.');

  const skew = CLOCK_SKEW_SECONDS * 1000;
  const issued = Date.parse(c.issued_at);
  const expires = Date.parse(c.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires)) return no('malformed', "The token's times are not readable.");
  if (now.getTime() + skew < issued) return no('not_yet_valid', `The token is issued at ${c.issued_at}, ahead of now.`);
  if (now.getTime() - skew > expires) return no('expired', `The token expired at ${c.expires_at}.`);
  if (c.audience !== opts.audience) return no('wrong_audience', `The token is for “${c.audience}”, and this executor is “${opts.audience}”.`);
  if (c.destination !== undefined && opts.destination !== c.destination) return no('wrong_destination', `The token may be executed only at “${c.destination}”.`);
  if (c.cnf !== undefined) {
    const p = popProblem(c, opts.pop, now);
    if (p) return no(p[0], p[1]);
  }
  if (opts.callerKey !== undefined && c.caller_key !== opts.callerKey) return no('wrong_caller', 'The token was requested with a different API key from the one this executor expects.');
  if (c.delegating_user_hash !== null && (opts.onBehalfOf === undefined || userHash(opts.onBehalfOf) !== c.delegating_user_hash)) return no('wrong_user', 'The token was approved on behalf of a different user, or this executor did not say whom it acts for.');
  if (c.may_delegate !== undefined && c.may_delegate !== false) return no('malformed', 'A gate token never grants authority to delegate.');
  // A token issued while the revocation state could not be read must be checked online, where it is spent.
  if (c.revocation_unread !== undefined) return no('revocation_unchecked', 'This token was issued while the revocation state could not be read: it must be spent online (POST /v1/gate/verify-token), which checks it again.');
  if (opts.agentId !== undefined && (c.agent ?? null) !== opts.agentId) return no('wrong_agent', c.agent ? `The token was issued to agent “${c.agent}”.` : 'The token was issued to no agent.');
  if (doing.principal !== c.principal) return no('wrong_principal', `The token authorizes “${c.principal}”.`);
  if (doing.action !== c.action) return no('wrong_action', `The token authorizes “${c.action}”.`);
  if (doing.target !== c.target) return no('wrong_target', `The token authorizes “${c.target}”.`);
  if (parametersHash(doing.parameters) !== c.parameters_hash) return no('parameters_differ', 'The parameters are not the ones that were authorized.');
  const outside = doing.scope.filter((s) => !c.scope.includes(s));
  if (outside.length) return no('out_of_scope', `Outside the token's scope: ${outside.slice(0, 5).join(', ')}.`);
  if (actionHash({ ...doing, scope: c.scope }) !== c.action_hash) return no('action_differs', 'The action as a whole does not hash to the one that was authorized.');
  const breach = limitBreach(c.limits, doing.parameters);
  if (breach) return no('over_limit', `The action is outside the token's limits: ${breach}.`);
  for (const b of c.state as { resource: string; version: string | number }[]) {
    const cur = opts.currentState?.[b.resource];
    if (cur === undefined) return no('state_unknown', `The token was approved against version ${b.version} of “${b.resource}”; pass the version you see now in currentState.`);
    if (String(cur) !== String(b.version)) return no('stale_state', `The token was approved against version ${b.version} of “${b.resource}”, and you see ${cur}. Ask the gate again.`);
  }
  if (!opts.nonceStore) return { ok: true, claims: c, spent: false };
  let fresh: boolean;
  try {
    fresh = await opts.nonceStore.spend(c.nonce, new Date(expires), now);
  } catch (err) {
    return no('nonce_unavailable', `Whether this token was used before could not be established, so it is refused: ${err instanceof Error ? err.message.slice(0, 160) : 'unknown error'}`);
  }
  if (!fresh) return no('already_used', 'This token has been presented before. A token authorizes one execution.');
  return { ok: true, claims: c, spent: true };
}

/** RFC 7638 thumbprint of a public JWK (OKP, EC or RSA). */
export function jwkThumbprint(jwk: Record<string, unknown>): string | null {
  const req: Record<string, string[]> = { OKP: ['crv', 'kty', 'x'], EC: ['crv', 'kty', 'x', 'y'], RSA: ['e', 'kty', 'n'] };
  const names = req[String(jwk.kty)];
  if (!names || names.some((n) => typeof jwk[n] !== 'string')) return null;
  return createHash('sha256').update(`{${names.map((n) => `${JSON.stringify(n)}:${JSON.stringify(jwk[n])}`).join(',')}}`, 'utf8').digest('base64url');
}

function popProblem(c: Record<string, any>, pop: VerifyOptions['pop'], now: Date): [Refusal, string] | null { // eslint-disable-line @typescript-eslint/no-explicit-any
  if (!pop) return ['pop_missing', 'This token is bound to a holder key: present a proof of possession signed by it.'];
  if (jwkThumbprint(pop.jwk) !== c.cnf.jkt) return ['pop_invalid', 'The proof is by another key than the one this token is bound to.'];
  const parts = String(pop.proof).split('.');
  if (parts.length !== 3) return ['pop_invalid', 'The proof is not a compact JWS.'];
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return ['pop_invalid', 'The proof does not decode.'];
  }
  const data = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
  const sig = Buffer.from(parts[2], 'base64url');
  let ok = false;
  try {
    const key = createPublicKey({ key: pop.jwk as never, format: 'jwk' });
    if ((header.alg === 'EdDSA' || header.alg === 'Ed25519') && pop.jwk.kty === 'OKP') ok = nodeVerify(null, data, key, sig);
    else if (header.alg === 'ES256' && pop.jwk.kty === 'EC') ok = nodeVerify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch {
    ok = false;
  }
  if (!ok) return ['pop_invalid', 'The proof does not verify under the holder key.'];
  if (claims.jti !== c.jti || claims.action_hash !== c.action_hash) return ['pop_invalid', 'The proof is for another token or another action.'];
  if (typeof claims.iat !== 'number' || Math.abs(now.getTime() / 1000 - claims.iat) > CLOCK_SKEW_SECONDS) return ['pop_invalid', `The proof is not fresh (within ${CLOCK_SKEW_SECONDS} seconds).`];
  return null;
}

/** One process's nonce store: enough for a single executor instance, not for a fleet. */
export function memoryNonceStore(): NonceStore {
  const seen = new Map<string, number>();
  return {
    async spend(nonce, expiresAt, now) {
      for (const [k, exp] of seen) if (exp < now.getTime()) seen.delete(k);
      if (seen.has(nonce)) return false;
      seen.set(nonce, expiresAt.getTime() + (CLOCK_SKEW_SECONDS * 2 + 900) * 1000);
      return true;
    },
  };
}

export interface RemoteOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

/**
 * Spend the token with Xyntherium (POST /v1/gate/verify-token), the one place that sees every presentation:
 * single use across every machine you run. Use it as the final step after verifyToken() passed locally.
 */
export async function spendRemotely(token: unknown, doing: Action, context: { audience: string; onBehalfOf?: string; currentState?: Record<string, string | number> }, o: RemoteOptions): Promise<VerifyResult> {
  const f = o.fetch ?? fetch;
  const res = await f(`${o.baseUrl ?? 'https://www.xyntherium.com'}/v1/gate/verify-token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${o.apiKey}` },
    body: JSON.stringify({ token, action: doing, spend: true, context: { audience: context.audience, ...(context.onBehalfOf ? { on_behalf_of: context.onBehalfOf } : {}), ...(context.currentState ? { current_state: context.currentState } : {}) } }),
  });
  if (!res.ok) return { ok: false, refusal: 'nonce_unavailable', detail: `The gate answered ${res.status}; the token is refused rather than used unchecked.` };
  const j = (await res.json()) as { valid: boolean; refusal: Refusal | null; detail: string };
  return j.valid ? { ok: true, claims: (token as { claims: Record<string, unknown> }).claims, spent: true } : { ok: false, refusal: j.refusal ?? 'malformed', detail: j.detail };
}

/** After acting: report the outcome, and get the final receipt (request → evidence → decision → token → outcome). */
export async function reconcile(token: unknown, outcome: { status: 'succeeded' | 'failed'; observed?: Record<string, unknown>; parameters?: unknown }, o: RemoteOptions): Promise<{ ok: boolean; status: number; body: unknown }> {
  const f = o.fetch ?? fetch;
  const res = await f(`${o.baseUrl ?? 'https://www.xyntherium.com'}/v1/gate/reconcile`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${o.apiKey}` }, body: JSON.stringify({ token, outcome }) });
  return { ok: res.ok, status: res.status, body: await res.json().catch(() => null) };
}

export * from './headers';
export * from './delegation';
export * from './payout';
