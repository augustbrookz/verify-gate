/**
 * Delegation chain tokens, offline (docs/protocol.md, "Delegation"): check the Xyn-Delegation header's chain where the
 * side effect happens, with no call to Xyntherium, and extend a chain you hold.
 *
 *   verifyDelegation(token, { keys, now })   the root's two signatures (Ed25519 AND ML-DSA-65), each hop's link to the
 *                                            block before it and its signature by that block's holder, each hop's scope
 *                                            within what it was given, every end time. Answers the last holder and the
 *                                            effective scope (the intersection of every hop's).
 *   delegationAllows(scope, action, now)     whether an action is within that scope.
 *   attenuateDelegation(token, hop, key)     add a hop, signed with your own Ed25519 private key (PKCS#8 PEM or raw).
 *
 * What only the service can tell you, offline cannot: whether a block was revoked, and whether each holder is still an
 * approved agent. Those are checked by POST /v1/agent-actions (and the gate) on every action.
 */
import { createPrivateKey, randomBytes, sign as nodeSign } from 'node:crypto';
import { b64u, ED25519_SPKI, jcs, MLDSA65_SPKI, sha256, sigOk, type TokenKeys } from './index';

export interface DelegationScope {
  actions: string[] | null;
  targets: string[] | null;
  max_amount: number | null;
  currency: string | null;
  not_after: string;
  /** Cumulative across the subtree; enforced online by the service (offline, only that hops never widen it). */
  budget?: number | null;
  /** How many more hops may follow. */
  max_depth?: number | null;
}
export type DelegationResult =
  | { ok: true; holder: string; contract: string; account: string; effective: DelegationScope; blocks: string[] }
  | { ok: false; refusal: 'malformed' | 'bad_signature' | 'unknown_key' | 'amplifies' | 'expired' | 'too_deep' | 'cycle'; detail: string };

const covers = (outer: string, inner: string) => outer === inner || (!outer.includes('.') ? inner.startsWith(`${outer}.`) : outer.endsWith('.*') && inner.startsWith(outer.slice(0, -1)) && inner.length > outer.length - 1);
const tcovers = (outer: string, inner: string) => outer === inner || (outer.endsWith('*') && inner.startsWith(outer.slice(0, -1)));

function over(c: DelegationScope, p: DelegationScope): string[] {
  const out: string[] = [];
  if (c.actions && p.actions && !c.actions.every((x) => p.actions!.some((y) => covers(y, x)))) out.push('actions');
  if (c.targets && p.targets && !c.targets.every((x) => p.targets!.some((y) => tcovers(y, x)))) out.push('targets');
  if (c.max_amount !== null && p.max_amount !== null && c.max_amount > p.max_amount) out.push('max_amount');
  if (c.currency !== null && p.currency !== null && c.currency !== p.currency) out.push('currency');
  if (Date.parse(c.not_after) > Date.parse(p.not_after)) out.push('not_after');
  if ((c.budget ?? null) !== null && (p.budget ?? null) !== null && (c.budget as number) > (p.budget as number)) out.push('budget');
  if ((c.max_depth ?? null) !== null && (p.max_depth ?? null) !== null && (c.max_depth as number) > (p.max_depth as number) - 1) out.push('max_depth');
  return out;
}
const minOf = (a: number | null, b: number | null) => (a === null ? b : b === null ? a : Math.min(a, b));
function narrow(p: DelegationScope, c: DelegationScope): DelegationScope {
  return {
    actions: c.actions === null ? p.actions : p.actions === null ? c.actions : c.actions.filter((x) => p.actions!.some((y) => covers(y, x))),
    targets: c.targets === null ? p.targets : p.targets === null ? c.targets : c.targets.filter((x) => p.targets!.some((y) => tcovers(y, x))),
    max_amount: c.max_amount === null ? p.max_amount : p.max_amount === null ? c.max_amount : Math.min(c.max_amount, p.max_amount),
    currency: c.currency ?? p.currency,
    not_after: Date.parse(c.not_after) <= Date.parse(p.not_after) ? c.not_after : p.not_after,
    budget: minOf(c.budget ?? null, p.budget ?? null),
    max_depth: minOf(c.max_depth ?? null, p.max_depth === null || p.max_depth === undefined ? null : p.max_depth - 1),
  };
}
const scopeOf = (v: unknown): DelegationScope | null => {
  const s = v as DelegationScope | null;
  const list = (x: unknown) => x === null || (Array.isArray(x) && x.every((y) => typeof y === 'string'));
  const num = (x: unknown) => x === undefined || x === null || typeof x === 'number';
  return s && typeof s === 'object' && list(s.actions) && list(s.targets) && (s.max_amount === null || typeof s.max_amount === 'number') && (s.currency === null || typeof s.currency === 'string') && typeof s.not_after === 'string' && Number.isFinite(Date.parse(s.not_after)) && num(s.budget) && num(s.max_depth) ? { ...s, budget: s.budget ?? null, max_depth: s.max_depth ?? null } : null;
};
const decode = (part: string): any => { // eslint-disable-line @typescript-eslint/no-explicit-any
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
};

export function verifyDelegation(token: unknown, o: { keys: TokenKeys; now?: Date }): DelegationResult {
  const no = (refusal: Exclude<DelegationResult, { ok: true }>['refusal'], detail: string): DelegationResult => ({ ok: false, refusal, detail });
  if (typeof token !== 'string' || token.length > 16_000 || !/^[A-Za-z0-9_.-]+$/.test(token)) return no('malformed', 'Not a delegation chain token.');
  const parts = token.split('.');
  if (parts.length > 9) return no('malformed', 'A chain has at most 8 hops.');
  const docs = parts.map(decode);
  if (docs.some((d) => !d || typeof d !== 'object')) return no('malformed', 'A block does not decode.');
  const root = docs[0];
  const c = root.claims;
  const sw = c?.signed_with;
  if (!c || c.v !== 'xyn-delegation/0' || c.kind !== 'root' || !sw || sw.alg !== 'Ed25519' || sw.also?.[0]?.alg !== 'ML-DSA-65') return no('malformed', 'The first block is not a root that names its two signatures.');
  const ed = (root.signatures ?? []).find((s: { alg: string }) => s.alg === 'Ed25519');
  const pq = (root.signatures ?? []).find((s: { alg: string }) => s.alg === 'ML-DSA-65');
  if (!ed || !pq) return no('bad_signature', 'The root needs both an Ed25519 and an ML-DSA-65 signature.');
  const ek = o.keys.ed25519.find((k) => k.key_id === sw.key_id);
  const pk = o.keys.mldsa.find((k) => k.key_id === sw.also[0].key_id);
  if (!ek || !pk) return no('unknown_key', 'The root was signed with a key this verifier does not trust.');
  const bytes = Buffer.from(jcs(c), 'utf8');
  if (!sigOk(ED25519_SPKI, b64u(ek.public_key), bytes, b64u(ed.value)) || !sigOk(MLDSA65_SPKI, b64u(pk.public_key), bytes, b64u(pq.value))) return no('bad_signature', 'A root signature does not match.');
  let effective = scopeOf(c.scope);
  if (!effective) return no('malformed', 'The root scope is not readable.');
  let holderKey: string = c.holder_key;
  let holder: string = c.holder;
  const blocks: string[] = [c.id];
  const seen = [{ holder: c.holder, key: c.holder_key }];
  for (let i = 1; i < docs.length; i++) {
    const h = docs[i].claims;
    const sig = docs[i].signature;
    if (!h || h.v !== 'xyn-delegation/0' || h.kind !== 'hop' || !sig || sig.alg !== 'Ed25519' || typeof sig.value !== 'string') return no('malformed', `Hop ${i} is not well formed.`);
    if (h.parent !== sha256(jcs(docs[i - 1]))) return no('malformed', `Hop ${i} does not name the block before it.`);
    if (!sigOk(ED25519_SPKI, b64u(holderKey), Buffer.from(jcs(h), 'utf8'), b64u(sig.value))) return no('bad_signature', `Hop ${i} is not signed by the holder of the block before it.`);
    if (effective.max_depth !== null && effective.max_depth !== undefined && effective.max_depth < 1) return no('too_deep', `Hop ${i} goes deeper than the chain allows.`);
    if (seen.some((x) => x.holder === h.holder || x.key === h.holder_key)) return no('cycle', `Hop ${i} hands authority back to a holder already on the chain.`);
    seen.push({ holder: h.holder, key: h.holder_key });
    const s = scopeOf(h.scope);
    if (!s) return no('malformed', `Hop ${i}'s scope is not readable.`);
    const wider = over(s, effective);
    if (wider.length) return no('amplifies', `Hop ${i} claims more than it was given: ${wider.join(', ')}.`);
    effective = narrow(effective, s);
    holderKey = h.holder_key;
    holder = h.holder;
    blocks.push(h.id);
  }
  if ((o.now ?? new Date()).getTime() > Date.parse(effective.not_after)) return no('expired', `The delegated authority ended at ${effective.not_after}.`);
  return { ok: true, holder, contract: c.contract, account: c.account, effective, blocks };
}

export function delegationAllows(s: DelegationScope, a: { action: string; target: string; parameters: unknown }, now: Date = new Date()): boolean {
  if (now.getTime() > Date.parse(s.not_after)) return false;
  if (s.actions && !s.actions.some((p) => p === a.action || (p.endsWith('.*') ? a.action.startsWith(p.slice(0, -1)) && a.action.length > p.length - 1 : !p.includes('.') && a.action.split('.')[0] === p))) return false;
  if (s.targets && !s.targets.some((p) => (p.endsWith('*') ? a.target.startsWith(p.slice(0, -1)) : a.target === p))) return false;
  const p = (a.parameters ?? {}) as Record<string, unknown>;
  if (s.max_amount !== null && !(typeof p.amount === 'number' && p.amount <= s.max_amount)) return false;
  if (s.currency !== null && !(typeof p.currency === 'string' && p.currency.toUpperCase() === s.currency)) return false;
  return true;
}

/** Extend a chain you hold: the next holder, their Ed25519 public key (raw, base64url) and a scope within yours. */
export function attenuateDelegation(token: string, hop: { holder: string; holderKey: string; scope: DelegationScope }, privateKey: string, now: Date = new Date()): string {
  const parts = token.split('.');
  const last = decode(parts[parts.length - 1]);
  if (!last) throw new Error('The token does not decode.');
  const claims = { v: 'xyn-delegation/0', kind: 'hop', id: randomBytes(16).toString('base64url'), parent: sha256(jcs(last)), holder: hop.holder, holder_key: hop.holderKey, scope: hop.scope, issued_at: now.toISOString() };
  const key = privateKey.includes('BEGIN') ? createPrivateKey(privateKey) : createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), b64u(privateKey)]), format: 'der', type: 'pkcs8' });
  const value = nodeSign(null, Buffer.from(jcs(claims), 'utf8'), key).toString('base64url');
  return `${token}.${Buffer.from(jcs({ claims, signature: { alg: 'Ed25519', value } }), 'utf8').toString('base64url')}`;
}
