/**
 * The agent action as compact HTTP headers, and the same for MCP tool calls, so a downstream API can check an action's
 * authority where the side effect happens, offline, before it acts (docs/protocol.md, "Headers").
 *
 *   Xyn-Action:        v=0; id=<agent action id>; envelope=<64 hex>; agent=<agent id>
 *   Xyn-Action-Token:  base64url(JCS(the gate token))     the action-bound, hybrid-signed token (Ed25519 + ML-DSA-65)
 *   Xyn-Receipt:       <the decision's receipt id>         to fetch and verify the signed receipt later
 *   Xyn-Delegation:    <the delegation chain token>        when the agent acts under delegated authority
 *
 * MCP: the same four values in the tool call's `_meta`, under "xyntherium/action", "xyntherium/action-token",
 * "xyntherium/receipt" and "xyntherium/delegation".
 *
 * The token is what authorizes, and verifyToken() checks it exactly as for any other executor: both signatures, the
 * action it is bound to, the audience, the limits, single use. Xyn-Action ties the call to its envelope and lifecycle
 * record; it authorizes nothing by itself, and a call whose Xyn-Action names another agent than the token is refused.
 */
import { jcs, verifyToken, type Action, type VerifyOptions, type VerifyResult } from './index';

export const ACTION_HEADER = 'xyn-action';
export const TOKEN_HEADER = 'xyn-action-token';
export const RECEIPT_HEADER = 'xyn-receipt';
export const DELEGATION_HEADER = 'xyn-delegation';
export const MCP_META = Object.freeze({ action: 'xyntherium/action', token: 'xyntherium/action-token', receipt: 'xyntherium/receipt', delegation: 'xyntherium/delegation' });

/** Header values are limited (a token with its ML-DSA-65 signature is about 5 KB encoded; servers commonly allow 8 KB+). */
export const HEADER_LIMITS = Object.freeze({ token: 16_384, other: 1_024 });

export interface ActionRef {
  id: string;
  envelope: string;
  agent: string;
}

export interface ActionHeaders {
  action: ActionRef;
  token: unknown;
  receipt: string | null;
  delegation: string | null;
}

const b64u = (s: string) => Buffer.from(s, 'utf8').toString('base64url');
const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$/;

/** The headers to send with a downstream call, from what POST /v1/agent-actions answered. */
export function encodeActionHeaders(v: { action: ActionRef; token: unknown; receipt?: string | null; delegation?: string | null }): Record<string, string> {
  if (!ID.test(v.action.id) || !/^[0-9a-f]{64}$/.test(v.action.envelope) || !ID.test(v.action.agent)) throw new Error('The action reference is not well formed.');
  const out: Record<string, string> = {
    [ACTION_HEADER]: `v=0; id=${v.action.id}; envelope=${v.action.envelope}; agent=${v.action.agent}`,
    [TOKEN_HEADER]: b64u(jcs(v.token)),
  };
  if (v.receipt) out[RECEIPT_HEADER] = v.receipt;
  if (v.delegation) out[DELEGATION_HEADER] = v.delegation;
  return out;
}

type HeaderSource = Headers | Record<string, string | string[] | undefined>;
const get = (h: HeaderSource, name: string): string | null => {
  if (typeof (h as Headers).get === 'function') return (h as Headers).get(name);
  const rec = h as Record<string, string | string[] | undefined>;
  const k = Object.keys(rec).find((x) => x.toLowerCase() === name);
  const v = k ? rec[k] : undefined;
  return Array.isArray(v) ? (v.length === 1 ? v[0] : null) : (v ?? null);
};

export type ReadHeaders = { ok: true; value: ActionHeaders } | { ok: false; refusal: 'malformed'; detail: string };

export function readActionHeaders(h: HeaderSource): ReadHeaders {
  const no = (detail: string): ReadHeaders => ({ ok: false, refusal: 'malformed', detail });
  const a = get(h, ACTION_HEADER);
  const t = get(h, TOKEN_HEADER);
  if (!a || !t) return no(`Both ${ACTION_HEADER} and ${TOKEN_HEADER} are required.`);
  if (a.length > HEADER_LIMITS.other || t.length > HEADER_LIMITS.token) return no('A header is longer than its limit.');
  const parts = Object.fromEntries(a.split(';').map((p) => p.trim().split('=').map((x) => x.trim())).filter((kv) => kv.length === 2));
  if (parts.v !== '0' || !ID.test(parts.id ?? '') || !/^[0-9a-f]{64}$/.test(parts.envelope ?? '') || !ID.test(parts.agent ?? '')) return no(`${ACTION_HEADER} must be "v=0; id=…; envelope=<64 hex>; agent=…".`);
  if (!/^[A-Za-z0-9_-]+$/.test(t)) return no(`${TOKEN_HEADER} is base64url.`);
  let token: unknown;
  try {
    token = JSON.parse(Buffer.from(t, 'base64url').toString('utf8'));
  } catch {
    return no(`${TOKEN_HEADER} does not decode to a token.`);
  }
  const receipt = get(h, RECEIPT_HEADER);
  const delegation = get(h, DELEGATION_HEADER);
  if (receipt !== null && (receipt.length > HEADER_LIMITS.other || !ID.test(receipt))) return no(`${RECEIPT_HEADER} is a receipt id.`);
  if (delegation !== null && (delegation.length > HEADER_LIMITS.token || !/^[A-Za-z0-9_.-]+$/.test(delegation))) return no(`${DELEGATION_HEADER} is a delegation chain token.`);
  return { ok: true, value: { action: { id: parts.id, envelope: parts.envelope, agent: parts.agent }, token, receipt, delegation } };
}

/**
 * Check a downstream request's headers against the action this service is about to perform: the token as verifyToken()
 * checks it, and the agent named in Xyn-Action being the token's principal.
 */
export async function verifyActionHeaders(h: HeaderSource, doing: Action, opts: VerifyOptions): Promise<VerifyResult & { action?: ActionRef }> {
  const r = readActionHeaders(h);
  if (!r.ok) return r;
  if (doing.principal !== `agent:${r.value.action.agent}`) return { ok: false, refusal: 'wrong_principal', detail: `${ACTION_HEADER} names agent “${r.value.action.agent}”, and this call acts as “${doing.principal}”.` };
  const v = await verifyToken(r.value.token, doing, opts);
  return v.ok ? { ...v, action: r.value.action } : v;
}

/** The same four values from an MCP tool call's `_meta`. */
export function readMcpMeta(meta: Record<string, unknown> | null | undefined): ReadHeaders {
  const m = meta ?? {};
  const s = (k: string) => (typeof m[k] === 'string' ? (m[k] as string) : undefined);
  return readActionHeaders({ [ACTION_HEADER]: s(MCP_META.action), [TOKEN_HEADER]: s(MCP_META.token), [RECEIPT_HEADER]: s(MCP_META.receipt), [DELEGATION_HEADER]: s(MCP_META.delegation) });
}

type McpResult = { content: { type: 'text'; text: string }[]; isError?: boolean };

/**
 * MCP middleware: wrap a tool handler so it runs only when the call carries a token for exactly this call. `describe`
 * turns the tool's arguments into the action the token must authorize. Without a valid token the handler is not called
 * and the tool answers an error naming the refusal.
 */
export function gateMcpTool<A, R>(handler: (args: A, extra: { _meta?: Record<string, unknown> } & Record<string, unknown>) => Promise<R>, o: { describe: (args: A) => Action; verify: VerifyOptions }) {
  return async (args: A, extra: { _meta?: Record<string, unknown> } & Record<string, unknown> = {}): Promise<R | McpResult> => {
    const r = readMcpMeta(extra._meta);
    const refuse = (refusal: string, detail: string): McpResult => ({ isError: true, content: [{ type: 'text', text: JSON.stringify({ refused: true, refusal, detail }) }] });
    if (!r.ok) return refuse(r.refusal, r.detail);
    const doing = o.describe(args);
    if (doing.principal !== `agent:${r.value.action.agent}`) return refuse('wrong_principal', `The call's action reference names agent “${r.value.action.agent}”.`);
    const v = await verifyToken(r.value.token, doing, o.verify);
    if (!v.ok) return refuse(v.refusal, v.detail);
    return handler(args, extra);
  };
}
