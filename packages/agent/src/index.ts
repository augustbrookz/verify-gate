/**
 * @xyntherium/agent — ask the gate before an agent acts (gate hardening round 3, phase E).
 *
 *   const xnt = new Xnt({ apiKey: process.env.XYN_KEY! });
 *   const r = await xnt.execute({ action: { principal: 'agent:payouts', action: 'payout.send', target: 'vendor:7',
 *     parameters: { amount: 400, currency: 'USD' }, scope: ['payouts:vendor:7'] },
 *     evidence: [{ id: 'invoice_approved', verify_action: '<receipt id>' }], policy: { rules: [...] } });
 *   if (r.proceed) await doIt(r.token); // the executor checks r.token with @xyntherium/gate-executor
 *
 * One call: it builds the gate request (with a fresh nonce), asks POST /v1/gate, and answers whether to
 * proceed, with the decision, the reasons, the token (enforce mode) and the receipt. The token is not
 * enforcement: the component that performs the action must check it (see @xyntherium/gate-executor).
 *
 * WHEN THE GATE CANNOT DECIDE (it answers UNAVAILABLE, a 503; or a network error, a timeout, any other 5xx): the same question is
 * asked again, with the same nonce and idempotency key, after a random wait that grows and is never shorter than the gate's
 * Retry-After. Asking again is safe, because asking runs nothing, and the gate gives one nonce one decision. It stops after
 * `retry.attempts` tries or `retry.budgetMs`, and a client-wide budget keeps retries to about one in ten requests, so many agents
 * retrying don't keep a struggling gate down.
 *
 * If there is still no decision, NOTHING RUNS WITHOUT ONE (owner's decisions of 2026-12-08 and 2026-12-09). The answer is
 * UNAVAILABLE, with reason GATE_UNREACHABLE. It is not a HOLD: nobody decided anything. The action is held here, and then:
 *   - money movements and irreversible actions are held FOR A PERSON: never replayed automatically
 *     (heldForPerson() lists them; onHeldForPerson tells you as they happen);
 *   - classes you name in `replayable` (reversible and low-risk, your call; money and irreversible-looking names are
 *     refused) are QUEUED in order. When the gate is back (any answer from it, a heartbeat, or a retry of the queue
 *     itself, which waits longer each time, up to a minute), each gets a real
 *     decision, in order, with its original nonce; it runs only if that decision lets it (the adapters run it for you;
 *     with execute() you get onReplayed). One that waited longer than maxHoldMs (15 minutes by default, at most 60)
 *     expires, HELD_EXPIRED, and never runs;
 *   - any other class is held for a person too.
 * The queue lives in this process: a restart drops it, and so nothing it held ever runs. When the process exits with
 * anything held, onDropped is called with every held entry (or one warning line is logged); a crash or a signal that
 * kills the process gives no notice, so keep onHeldForPerson's entries in your own store if a person must see them.
 *
 * ON ESCALATE: the gate asks a person. onEscalate is called in this process with the full action, amounts and payees
 * included: the gate reads them to check rules and stores only their hashes (an allowed money movement's amount is the
 * one exception, kept for its running total), so this is where you show them to that person.
 *
 * THE HEARTBEAT (owner's item 9d): the client remembers when it last heard from the gate (any answer, or
 * GET /v1/gate/heartbeat; startHeartbeat() polls it) and whether safe mode is on. heartbeatState() reports it, for an
 * agent that wants to stop asking while the gate is gone. It allows nothing.
 */

export const MONEY_CLASSES = ['charge', 'escrow', 'escrow_release', 'payment', 'payments', 'payout', 'refund', 'transfer', 'wire', 'withdrawal'];

export interface ProposedAction {
  principal: string;
  action: string;
  target: string;
  parameters: Record<string, unknown> | unknown[];
  scope: string[];
  agent_id?: string;
  workflow_id?: string;
}

export interface ExecuteInput {
  action: ProposedAction;
  /** The policy: a stored contract's key, or { rules } inline, as /v1/gate takes it. */
  policy: unknown;
  evidence?: { id: string; verify_action: string; max_age_seconds?: number; reference_id?: string; corroborated_by?: string }[];
  records?: unknown[];
  audience?: string;
  on_behalf_of?: string;
  limits?: Record<string, unknown>;
  post_conditions?: unknown[];
  state?: { resource: string; version: string | number }[];
  nonce?: string;
  /**
   * Your own name for this one action, from your own record (an order id, a payment reference), so it survives a
   * restart: send the same key every time you ask for the same action. Within 24 hours of an ALLOW, the gate answers
   * that decision again, with no new token, and `proceed` is false: the action was already decided (`idempotency` says
   * whether its token was spent). The same key with another action is refused (409 idempotency_key_conflict).
   */
  idempotency_key?: string;
}

export interface ExecuteResult {
  /** Proceed with the action? In shadow mode the gate blocks nothing: proceed is true, and `would` says what it decided. */
  proceed: boolean;
  /** UNAVAILABLE: the gate could not decide. Every other one is a decision it made. */
  decision: 'ALLOW' | 'HOLD' | 'BLOCK' | 'ESCALATE' | 'UNKNOWN' | 'UNAVAILABLE';
  /** The gate's id for this decision (null when the gate gave none: offline, or an error answer). */
  decision_id?: string | null;
  /** For HOLD, UNKNOWN and ESCALATE: what the gate says would change the answer. */
  resolve?: unknown[];
  mode: 'shadow' | 'enforce' | 'offline';
  would: string;
  reasons: { code: string; detail?: string }[];
  token: unknown | null;
  receipt_url: string | null;
  /** Always null: nothing is decided offline (every class fails closed when the gate cannot be reached). */
  offline: null;
  /** When the gate could not answer: where this action is held (queued for replay, or for a person). */
  held?: HeldEntry | null;
  /**
   * Set when this answer is the decision already made for your idempotency key: `proceed` is false, there is no token,
   * and `token` says whether the first answer's token was spent (the action was carried out), is unspent, expired, or
   * there was none (shadow mode).
   */
  idempotency?: { replayed: true; decision_id: string; token: 'spent' | 'unspent' | 'expired' | 'none'; token_expires_at: string | null } | null;
  /** Set for an Agent Action Envelope (declare()): the lifecycle record and the headers for downstream calls. */
  agent_action?: { id: string; state: string; envelope_hash: string; agent_id: string } | null;
  headers?: Record<string, string> | null;
}

/** An Agent Action Envelope (docs/protocol.md), as declare() takes it: "envelope" and "nonce" are filled in. */
export interface EnvelopeInput {
  agent: { id: string; credential?: string; manifest_hash?: string };
  authority?: { contract: string; version?: number };
  delegation?: string;
  /** A delegation chain another system issued, under an anchor approved on the account page. */
  external_delegation?: { format: 'aat-02' | 'wimse-adc-03' | 'biscuit-3' | 'rfc8693-act'; anchor: string; tokens: string[]; pop?: string; pop_jwk?: Record<string, unknown> };
  /** References to artifacts other systems issued (workload id, transaction token, A2A task, AP2 mandate, RFC 9421 signature). */
  refs?: Record<string, unknown>;
  action: { action: string; target: string; parameters: Record<string, unknown> | unknown[]; scope: string[] };
  expected_outcome?: { system: string; fields: unknown[]; reconcile_within_seconds?: number };
  evidence?: ExecuteInput['evidence'];
  policy?: unknown;
  audience?: string;
  limits?: Record<string, unknown>;
  post_conditions?: unknown[];
  state?: { resource: string; version: string | number }[];
  workflow_id?: string;
  nonce?: string;
}

export interface XntOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  now?: () => Date;
  /** How to wait (tests). */
  sleep?: (ms: number) => Promise<void>;
  /** How long a contact with the gate counts as fresh in heartbeatState() (default 60 s; capped by the gate's TTL). */
  heartbeatMaxAgeMs?: number;
  /** Action classes you judge reversible and low-risk: queued and replayed in order when the gate is back. */
  replayable?: string[];
  /** How long a queued action may wait for its decision before it expires (default 15 minutes, at most 60). */
  maxHoldMs?: number;
  /** Replay the queue as soon as the gate answers again (default true). */
  autoReplay?: boolean;
  /** Each queued action's real decision, when it was replayed (or that it expired). */
  onReplayed?: (entry: HeldEntry, result: ExecuteResult, outcome: ReplayOutcome) => void | Promise<void>;
  /** An action held for a person (money, irreversible, or not replayable): it is never replayed automatically. */
  onHeldForPerson?: (entry: HeldEntry) => void | Promise<void>;
  /**
   * The gate answered ESCALATE: a person decides. Called in this process with the full action, its amounts and payees
   * included, so you can show them to the person who decides. The gate reads them to check rules and stores only their
   * hashes (one exception: an allowed money movement keeps its amount, with a hash of its counterparty, for at most 30
   * days, for its running total), so it cannot show a person the amount or the payee of an ESCALATE. This callback is
   * where you do. Errors it throws are ignored.
   */
  onEscalate?: (event: EscalateEvent) => void | Promise<void>;
  /**
   * This process is exiting with actions still held (queued, or held for a person): they are dropped, never run, and
   * not kept anywhere. Called synchronously from the process's exit event (Node), with every held entry. Without it, one
   * warning line is logged. A process killed by a signal or a crash gets no exit event: record onHeldForPerson's
   * entries in your own store if a person must see them after a restart.
   */
  onDropped?: (entries: HeldEntry[]) => void;
  /** Asking again when the gate can't decide. false: ask once. */
  retry?: Partial<RetryPolicy> | false;
}

export interface RetryPolicy {
  /** How many times to ask in all (default 4, at most 10). */
  attempts: number;
  /** The wait before the second try is random, up to this; it doubles for each one after (default 250 ms). */
  baseMs: number;
  /** No wait is longer, unless the gate's Retry-After is (default 5 s). */
  maxMs: number;
  /** All the waits together (default 15 s, at most 2 minutes). A Retry-After that doesn't fit ends the trying. */
  budgetMs: number;
}
export const RETRY: Readonly<RetryPolicy> = Object.freeze({ attempts: 4, baseMs: 250, maxMs: 5_000, budgetMs: 15_000 });
/** Retries a client may make beyond its requests: ten to start, and a tenth of one more for each request. */
export const RETRY_TOKENS = Object.freeze({ most: 10, perRequest: 0.1 });
/** How long the queue waits before it asks again by itself: a random time up to this, doubling each time. */
export const QUEUE_RETRY = Object.freeze({ baseMs: 5_000, maxMs: 60_000 });

/** What onEscalate is given: the decision, and the action as this process sent it (parameters in full). */
export interface EscalateEvent {
  decision_id: string | null;
  /** The action exactly as this process sent it to the gate, parameters included (amounts and payees as they are). */
  action: { principal?: string; action: string; target: string; parameters: Record<string, unknown> | unknown[]; scope: string[]; agent_id?: string };
  reasons: { code: string; detail?: string }[];
  resolve: unknown[];
  receipt_url: string | null;
  mode: ExecuteResult['mode'];
  /** A person has this long from the decision to answer it (the gate's approval window: 24 hours). */
  answer_within_seconds: number;
}

/** An action held while the gate could not answer. */
export interface HeldEntry {
  id: string;
  /** queued: replayed in order when the gate is back; person: a person decides, never replayed automatically. */
  kind: 'queued' | 'person';
  action: string;
  held_at: string;
  /** For a queued one: when it expires if it has not had its decision. */
  expires_at: string | null;
}

/** How long a person has to answer an ESCALATE before the gate no longer accepts their answer (the gate's own window). */
export const ESCALATE_WINDOW_SECONDS = 24 * 3600;
/** The default and the ceiling for how long a queued action waits (owner's decision of 2026-12-09: 15 minutes). */
export const HOLD_LIMITS = Object.freeze({ defaultMs: 15 * 60_000, maxMs: 60 * 60_000, queue: 500 });
/** Names that look irreversible: never replayable, whatever the configuration says. */
export const IRREVERSIBLE = /^(delete|remove|purge|drop|destroy|erase|revoke|terminate|wire|transfer|withdraw)/i;
const UNREACHABLE = Symbol('unreachable');
type Answer = { res: Response; j: Record<string, any> | null } | typeof UNREACHABLE; // eslint-disable-line @typescript-eslint/no-explicit-any
/** What a replayed action did once it had its decision: ran (with its value or error), or did not run. */
export interface ReplayOutcome { ran: boolean; value?: unknown; error?: unknown }
interface Queued { entry: HeldEntry; at: number; kind: 'execute' | 'declare'; input: ExecuteInput | EnvelopeInput; run?: (r: ExecuteResult) => Promise<unknown> }

/** Whether an action may ever be replayed: a named replayable class, and nothing in it looks like money or irreversible. */
export function isReplayable(action: string, replayable: readonly string[], parameters?: unknown): boolean {
  const parts = action.toLowerCase().split(/[.:/]/);
  if (!replayable.map((c) => c.toLowerCase()).includes(parts[0])) return false;
  if (parts.some((p) => MONEY_CLASSES.includes(p) || IRREVERSIBLE.test(p))) return false;
  // Parameters that carry an amount or a currency are a money movement, whatever the name says.
  if (parameters && typeof parameters === 'object' && !Array.isArray(parameters) && ('amount' in parameters || 'currency' in parameters)) return false;
  return true;
}

/** What the client knows of the gate's heartbeat. */
export interface HeartbeatState {
  fresh: boolean;
  last_contact: string | null;
  safe_mode: boolean;
}

const classOf = (action: string) => action.split('.')[0].toLowerCase();
const nonce = () => Array.from(crypto.getRandomValues(new Uint8Array(18)), (b) => b.toString(16).padStart(2, '0')).join('');

/** RFC 8785 (JCS), for the token header. */
const jcs = (v: unknown): string => {
  if (v === null || typeof v === 'boolean' || typeof v === 'number' || typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${jcs(o[k])}`).join(',')}}`;
};

/**
 * One exit listener for the whole module, over weak references: an Xnt made per request is still freed, and a process
 * with many clients never stacks up listeners. Node only (other runtimes have no exit event).
 */
const exitWatched = new Set<WeakRef<{ dropOnExit(): unknown }>>();
let exitListening = false;
function watchForExit(x: { dropOnExit(): unknown }): void {
  const proc = (globalThis as { process?: { once?: (ev: string, fn: () => void) => unknown } }).process;
  if (!proc?.once || typeof WeakRef === 'undefined') return;
  if (exitWatched.size > 1000) for (const r of exitWatched) if (!r.deref()) exitWatched.delete(r);
  exitWatched.add(new WeakRef(x));
  if (exitListening) return;
  exitListening = true;
  proc.once('exit', () => {
    for (const r of exitWatched) r.deref()?.dropOnExit();
  });
}

export class Xnt {
  private readonly o: Required<Pick<XntOptions, 'baseUrl' | 'timeoutMs'>> & XntOptions;
  private lastContact = 0;
  private ttlMs = Infinity;
  private safeMode = false;
  private queue: Queued[] = [];
  private person: HeldEntry[] = [];
  private replaying: Promise<ReplayReport> | null = null;
  private readonly maxHoldMs: number;
  private readonly retry: RetryPolicy;
  private retryTokens: number = RETRY_TOKENS.most;
  private queueTimer: ReturnType<typeof setTimeout> | null = null;
  private queueTries = 0;

  constructor(o: XntOptions) {
    // Removed 2026-12-08 (owner's decision): no class fails open. Saying otherwise is a configuration error, not ignored.
    if (((o as { failOpen?: unknown[] }).failOpen ?? []).length) throw new Error('failOpen was removed: every action class fails closed when the gate cannot be reached.');
    for (const c of o.replayable ?? []) {
      if (MONEY_CLASSES.includes(c.toLowerCase()) || IRREVERSIBLE.test(c)) throw new Error(`“${c}” cannot be replayable: money movements and irreversible actions stay held for a person.`);
    }
    const hold = o.maxHoldMs ?? HOLD_LIMITS.defaultMs;
    if (!(hold > 0 && hold <= HOLD_LIMITS.maxMs)) throw new Error(`maxHoldMs must be more than 0 and at most ${HOLD_LIMITS.maxMs} (60 minutes).`);
    this.maxHoldMs = hold;
    this.retry = o.retry === false ? { ...RETRY, attempts: 1 } : { ...RETRY, ...o.retry };
    const r = this.retry;
    if (!(Number.isInteger(r.attempts) && r.attempts >= 1 && r.attempts <= 10 && r.baseMs > 0 && r.maxMs >= r.baseMs && r.budgetMs >= 0 && r.budgetMs <= 120_000)) throw new Error('retry: attempts is 1 to 10, baseMs more than 0 and at most maxMs, and budgetMs at most 120000 (2 minutes).');
    this.o = { baseUrl: 'https://www.xyntherium.com', timeoutMs: 10_000, ...o };
  }

  /**
   * The same request until the gate decides, or the tries, the time or the client's retry budget run out. `still`: the gate was
   * still deciding this very nonce (409 idempotency_in_progress), which its answer to an earlier try can be.
   */
  private async request(path: string, body: unknown): Promise<Answer> {
    this.retryTokens = Math.min(RETRY_TOKENS.most, this.retryTokens + RETRY_TOKENS.perRequest);
    let left = this.retry.budgetMs;
    for (let n = 1; ; n++) {
      const { answer, after, again } = await this.once(path, body);
      if (!again || n >= this.retry.attempts || this.retryTokens < 1) return answer;
      const most = Math.min(this.retry.maxMs, this.retry.baseMs * 2 ** (n - 1));
      // Random all the way down, so clients that failed together don't come back together; on top of what the gate asked for.
      const wait = (after ?? 0) + Math.random() * most;
      if (wait > left) return answer;
      left -= wait;
      this.retryTokens--;
      await (this.o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))))(wait);
    }
  }

  /** One try. Unreachable: a network error, a timeout or a 5xx. Any other answer is a contact. */
  private async once(path: string, body: unknown): Promise<{ answer: Answer; after: number | null; again: boolean }> {
    const f = this.o.fetch ?? fetch;
    let res: Response | null = null;
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), this.o.timeoutMs);
      res = await f(`${this.o.baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${this.o.apiKey}` }, body: JSON.stringify(body), signal: ctl.signal });
      clearTimeout(t);
    } catch {
      res = null;
    }
    const asked = Number(res?.headers?.get?.('retry-after') ?? NaN);
    const after = Number.isFinite(asked) && asked >= 0 ? asked * 1000 : null;
    if (!res || res.status >= 500) return { answer: UNREACHABLE, after, again: true };
    this.contact();
    const j = (await res.json().catch(() => null)) as Record<string, any> | null; // eslint-disable-line @typescript-eslint/no-explicit-any
    return { answer: { res, j }, after, again: res.status === 409 && j?.error?.code === 'idempotency_in_progress' };
  }

  /** After any answer from the gate: replay what was queued, in order (unless autoReplay is false). */
  private recovered(): void {
    if (this.o.autoReplay !== false && this.queue.length && !this.replaying) void this.replayHeld();
  }

  /**
   * prepare → ask the gate → the decision, the reasons and the token. `run` is what to do if a queued replay is later
   * allowed (the adapters pass the tool call itself); without it a replay only reports its decision (onReplayed).
   */
  async execute(input: ExecuteInput, opts?: { run?: (r: ExecuteResult) => Promise<unknown> }): Promise<ExecuteResult> {
    const inp: ExecuteInput = { ...input, nonce: input.nonce ?? nonce() };
    const r = await this.decideExecute(inp);
    if (r === UNREACHABLE) return this.hold('execute', inp, inp.action.action, inp.action.parameters, opts?.run);
    this.recovered();
    this.escalated(inp.action, r);
    return r;
  }

  private async decideExecute(input: ExecuteInput): Promise<ExecuteResult | typeof UNREACHABLE> {
    const body = { action: input.action, nonce: input.nonce, contract: input.policy, ...(input.records ? { records: input.records } : {}), ...(input.evidence ? { evidence: input.evidence } : {}), ...(input.audience ? { audience: input.audience } : {}), ...(input.on_behalf_of ? { on_behalf_of: input.on_behalf_of } : {}), ...(input.limits ? { limits: input.limits } : {}), ...(input.post_conditions ? { post_conditions: input.post_conditions } : {}), ...(input.state ? { state: input.state } : {}), ...(input.idempotency_key ? { idempotency_key: input.idempotency_key } : {}) };
    const a = await this.request('/v1/gate', body);
    if (a === UNREACHABLE) return a;
    const { res, j } = a;
    if (!j || !res.ok) return { proceed: false, decision: 'HOLD', mode: 'enforce', would: 'HOLD', reasons: [{ code: j?.error?.code ?? `http_${res.status}`, detail: j?.error?.message }], token: null, receipt_url: null, offline: null };
    const decision = j.decision as ExecuteResult['decision'];
    const shadow = j.mode !== 'enforce';
    // The decision already made for this idempotency key: never proceed again, in any mode.
    const again = j.replayed === true && j.idempotency && typeof j.idempotency === 'object' ? (j.idempotency as ExecuteResult['idempotency']) : null;
    return { proceed: again ? false : shadow ? true : decision === 'ALLOW' && !!j.token, ...(again ? { idempotency: again } : {}), decision, decision_id: typeof j.decision_id === 'string' ? j.decision_id : null, ...(Array.isArray(j.resolve) ? { resolve: j.resolve } : {}), mode: shadow ? 'shadow' : 'enforce', would: decision, reasons: (j.reasons ?? []).map((r: { code: string; detail?: string }) => ({ code: r.code, detail: r.detail })), token: j.token ?? null, receipt_url: j.receipt_url ?? null, offline: null };
  }

  /**
   * An Agent Action Envelope: POST /v1/agent-actions. The lifecycle's own checks, then the gate. Fails closed: if it
   * cannot be reached the answer is HOLD (an envelope is never decided offline).
   */
  async declare(input: EnvelopeInput, opts?: { run?: (r: ExecuteResult) => Promise<unknown> }): Promise<ExecuteResult> {
    const inp: EnvelopeInput = { ...input, nonce: input.nonce ?? nonce() };
    const r = await this.decideDeclare(inp);
    if (r === UNREACHABLE) return this.hold('declare', inp, inp.action.action, inp.action.parameters, opts?.run);
    this.recovered();
    this.escalated({ ...inp.action, agent_id: inp.agent.id }, r);
    return r;
  }

  /** The gate answered ESCALATE: tell onEscalate, in this process, with the action as sent. Never throws. */
  private escalated(action: EscalateEvent['action'], r: ExecuteResult): void {
    if (r.decision !== 'ESCALATE' || !this.o.onEscalate) return;
    const event: EscalateEvent = { decision_id: r.decision_id ?? null, action, reasons: r.reasons, resolve: r.resolve ?? [], receipt_url: r.receipt_url, mode: r.mode, answer_within_seconds: ESCALATE_WINDOW_SECONDS };
    try {
      void Promise.resolve(this.o.onEscalate(event)).catch(() => undefined);
    } catch {
      /* the callback's own error is not the gate's answer */
    }
  }

  private async decideDeclare(input: EnvelopeInput): Promise<ExecuteResult | typeof UNREACHABLE> {
    const body = { envelope: 'xyn-agent-action/0', ...input };
    const held = (code: string, detail?: string): ExecuteResult => ({ proceed: false, decision: 'HOLD', mode: 'enforce', would: 'HOLD', reasons: [{ code, detail }], token: null, receipt_url: null, offline: null, agent_action: null, headers: null });
    const a = await this.request('/v1/agent-actions', body);
    if (a === UNREACHABLE) return a;
    const { res, j } = a;
    if (!j || !res.ok) return held(j?.error?.code ?? `http_${res.status}`, j?.error?.message);
    const decision = j.decision as ExecuteResult['decision'];
    const gate = (j.gate ?? null) as Record<string, any> | null; // eslint-disable-line @typescript-eslint/no-explicit-any
    const decisionId = typeof gate?.decision_id === 'string' ? gate.decision_id : null;
    const shadow = j.mode === 'shadow';
    const token = gate?.token ?? null;
    const stageReasons = ((j.stages ?? []) as { status: string; code: string; detail?: string }[]).filter((x) => x.status === 'FAILED').map((x) => ({ code: x.code, detail: x.detail }));
    const ref = { id: String(j.id), state: String(j.state), envelope_hash: String(j.envelope_hash), agent_id: String(j.agent_id) };
    return {
      // A lifecycle stage that failed refuses in any mode; otherwise shadow blocks nothing, and enforce needs the token.
      proceed: stageReasons.length ? false : shadow ? true : decision === 'ALLOW' && !!token,
      decision,
      decision_id: decisionId,
      ...(Array.isArray(gate?.resolve) ? { resolve: gate!.resolve as unknown[] } : {}),
      mode: shadow ? 'shadow' : 'enforce',
      would: decision,
      reasons: [...stageReasons, ...((gate?.reasons ?? []) as { code: string; detail?: string }[]).map((r) => ({ code: r.code, detail: r.detail }))],
      token,
      receipt_url: (j.receipts?.authorized as string | undefined) ?? null,
      offline: null,
      agent_action: ref,
      headers: token ? actionHeaders(ref, token, typeof j.receipts?.authorized === 'string' ? String(j.receipts.authorized).split('/').pop() : null) : null,
    };
  }

  /** DISPATCHED: after the executor redeemed the token (POST /v1/agent-actions/{id}/dispatched). */
  async dispatched(actionId: string, reference?: string): Promise<{ ok: boolean; status: number; body: unknown }> {
    return this.post(`/v1/agent-actions/${encodeURIComponent(actionId)}/dispatched`, reference ? { reference } : {});
  }

  /** The first name of dispatched(). */
  async executed(actionId: string, reference?: string): Promise<{ ok: boolean; status: number; body: unknown }> {
    return this.dispatched(actionId, reference);
  }

  /** OBSERVED (or FAILED, or RECONCILIATION_REQUIRED): what the executor saw. A 200 or a "done" is OBSERVED, never more. */
  async observed(actionId: string, status: 'succeeded' | 'failed' | 'unknown', reference?: string): Promise<{ ok: boolean; status: number; body: unknown }> {
    return this.post(`/v1/agent-actions/${encodeURIComponent(actionId)}/observed`, { status, ...(reference ? { reference } : {}) });
  }

  /** OUTCOME_VERIFIED: a verify_state run against the receiving system's record (POST /v1/agent-actions/{id}/outcome). */
  async outcome(actionId: string, verifyStateId: string): Promise<{ ok: boolean; status: number; body: unknown }> {
    return this.post(`/v1/agent-actions/${encodeURIComponent(actionId)}/outcome`, { verify_state: verifyStateId });
  }

  private async post(path: string, body: unknown): Promise<{ ok: boolean; status: number; body: unknown }> {
    const f = this.o.fetch ?? fetch;
    try {
      const res = await f(`${this.o.baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${this.o.apiKey}` }, body: JSON.stringify(body) });
      return { ok: res.ok, status: res.status, body: await res.json().catch(() => null) };
    } catch {
      return { ok: false, status: 0, body: null };
    }
  }

  private nowMs(): number {
    return (this.o.now?.() ?? new Date()).getTime();
  }
  private contact(): void {
    this.lastContact = this.nowMs();
  }

  /** Whether the gate was heard from recently enough to keep the offline fallback open. */
  heartbeatState(): HeartbeatState {
    const maxAge = Math.min(this.o.heartbeatMaxAgeMs ?? 60_000, this.ttlMs);
    const fresh = this.lastContact > 0 && this.nowMs() - this.lastContact <= maxAge;
    return { fresh, last_contact: this.lastContact ? new Date(this.lastContact).toISOString() : null, safe_mode: this.safeMode };
  }

  /** GET /v1/gate/heartbeat once. A failure changes nothing but the age of the last contact. */
  async heartbeat(): Promise<{ ok: boolean; state: HeartbeatState }> {
    const f = this.o.fetch ?? fetch;
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), this.o.timeoutMs);
      const res = await f(`${this.o.baseUrl}/v1/gate/heartbeat`, { method: 'GET', headers: { authorization: `Bearer ${this.o.apiKey}` }, signal: ctl.signal });
      clearTimeout(t);
      const j = (await res.json().catch(() => null)) as { object?: string; ttl_seconds?: unknown; safe_mode?: unknown } | null;
      if (!res.ok || j?.object !== 'gate.heartbeat') return { ok: false, state: this.heartbeatState() };
      this.contact();
      // Safe mode is believed only when the answer says false in so many words.
      this.safeMode = j.safe_mode !== false;
      if (typeof j.ttl_seconds === 'number' && j.ttl_seconds > 0) this.ttlMs = j.ttl_seconds * 1000;
      this.recovered();
      return { ok: true, state: this.heartbeatState() };
    } catch {
      return { ok: false, state: this.heartbeatState() };
    }
  }

  /** Poll the heartbeat every intervalMs (default 30 s). Returns the function that stops it. */
  startHeartbeat(intervalMs = 30_000): () => void {
    void this.heartbeat();
    const id = setInterval(() => void this.heartbeat(), intervalMs);
    (id as { unref?: () => void }).unref?.();
    return () => clearInterval(id);
  }

  /**
   * The gate could not be reached, was slow, or failed: every class is held. A replayable one is queued for a real
   * decision later; anything else (money, irreversible, not named replayable) is held for a person.
   */
  /**
   * B7: what is held lives in this process only, and a restart drops it (unchanged). When the process exits with
   * anything held, say so: onDropped with every held entry, or one warning line. Registered once, when something is
   * first held; Node only (other runtimes have no exit event to listen to).
   */
  private exitWatched = false;
  private watchExit(): void {
    if (this.exitWatched) return;
    this.exitWatched = true;
    watchForExit(this);
  }
  /** What the exit hook does (public so it can be tested without ending the process). */
  dropOnExit(): HeldEntry[] {
    const dropped = [...this.queue.map((q) => ({ ...q.entry })), ...this.person.map((e) => ({ ...e }))];
    if (!dropped.length) return dropped;
    try {
      if (this.o.onDropped) this.o.onDropped(dropped);
      else console.warn(`[xyntherium] this process is exiting with ${dropped.length} held action${dropped.length === 1 ? '' : 's'}, dropped and never run: ${dropped.map((d) => `${d.id} (${d.action}, held for ${d.kind === 'person' ? 'a person' : 'replay'} since ${d.held_at})`).join('; ')}`);
    } catch {
      /* exiting either way */
    }
    return dropped;
  }

  private hold(kind: Queued['kind'], input: ExecuteInput | EnvelopeInput, action: string, parameters: unknown, run?: Queued['run']): ExecuteResult {
    this.expire();
    this.watchExit();
    const cls = classOf(action);
    const now = this.nowMs();
    const replay = isReplayable(action, this.o.replayable ?? [], parameters);
    const hb = this.heartbeatState();
    const safe = hb.safe_mode ? ' Its last heartbeat also said safe mode is on.' : '';
    const out = (code: string, detail: string, held: HeldEntry | null): ExecuteResult => ({ proceed: false, decision: 'UNAVAILABLE', mode: 'offline', would: 'UNAVAILABLE', reasons: [{ code, detail }], token: null, receipt_url: null, offline: null, held, ...(kind === 'declare' ? { agent_action: null, headers: null } : {}) });
    const id = `held_${String(input.nonce)}`;
    if (replay && this.queue.length >= HOLD_LIMITS.queue) return out('HOLD_QUEUE_FULL', `The gate could not be reached and ${HOLD_LIMITS.queue} actions already wait for it, so “${cls}” is not queued and does not run.${safe}`, null);
    if (replay) {
      const entry: HeldEntry = { id, kind: 'queued', action, held_at: new Date(now).toISOString(), expires_at: new Date(now + this.maxHoldMs).toISOString() };
      this.queue.push({ entry, at: now, kind, input, run });
      this.askLater();
      return out('GATE_UNREACHABLE', `The gate could not be reached, so “${cls}” is held and queued: when the gate answers again it gets a real decision, in order, and runs only if that decision allows it. It expires at ${entry.expires_at}.${safe}`, entry);
    }
    const entry: HeldEntry = { id, kind: 'person', action, held_at: new Date(now).toISOString(), expires_at: null };
    this.person.push(entry);
    void Promise.resolve(this.o.onHeldForPerson?.(entry)).catch(() => undefined);
    return out('GATE_UNREACHABLE', `The gate could not be reached, so “${cls}” is held for a person: money movements, irreversible actions and classes not named replayable are never replayed automatically.${safe}`, entry);
  }

  /** The queue asks again by itself, waiting longer each time, until it is empty. Never keeps the process alive. */
  private askLater(): void {
    if (this.o.autoReplay === false || this.queueTimer || !this.queue.length) return;
    const wait = QUEUE_RETRY.baseMs / 2 + Math.random() * Math.min(QUEUE_RETRY.maxMs, QUEUE_RETRY.baseMs * 2 ** this.queueTries);
    this.queueTries++;
    this.queueTimer = setTimeout(() => {
      this.queueTimer = null;
      void this.replayHeld().then(() => this.askLater(), () => this.askLater());
    }, wait);
    (this.queueTimer as { unref?: () => void }).unref?.();
  }

  /** Queued actions that waited past the limit expire: HELD_EXPIRED, never run. */
  private expire(): void {
    const now = this.nowMs();
    const keep: Queued[] = [];
    for (const q of this.queue) {
      if (now - q.at <= this.maxHoldMs) { keep.push(q); continue; }
      const r: ExecuteResult = { proceed: false, decision: 'UNAVAILABLE', mode: 'offline', would: 'UNAVAILABLE', reasons: [{ code: 'HELD_EXPIRED', detail: `Held since ${q.entry.held_at} without a decision, past the ${Math.round(this.maxHoldMs / 60_000)}-minute limit: it did not run.` }], token: null, receipt_url: null, offline: null, held: q.entry };
      void Promise.resolve(this.o.onReplayed?.(q.entry, r, { ran: false })).catch(() => undefined);
    }
    this.queue = keep;
  }

  /**
   * Replay the queue: each queued action, oldest first, gets a real decision with its original nonce, and runs only if
   * that decision lets it. Stops at the first one the gate still cannot answer, which keeps its place. One replay at a
   * time; a second call waits for the first.
   */
  async replayHeld(): Promise<ReplayReport> {
    if (this.replaying) return this.replaying;
    this.replaying = (async () => {
      const report: ReplayReport = { decided: 0, ran: 0, expired: 0, remaining: 0 };
      const before = this.queue.length;
      this.expire();
      report.expired = before - this.queue.length;
      while (this.queue.length) {
        const q = this.queue[0];
        if (this.nowMs() - q.at > this.maxHoldMs) { const n = this.queue.length; this.expire(); report.expired += n - this.queue.length; continue; }
        const r = q.kind === 'execute' ? await this.decideExecute(q.input as ExecuteInput) : await this.decideDeclare(q.input as EnvelopeInput);
        if (r === UNREACHABLE) break;
        this.queue.shift();
        report.decided++;
        const result: ExecuteResult = { ...r, held: q.entry };
        // A replayed action the gate now escalates: a person decides, as for any other.
        if (q.kind === 'execute') this.escalated((q.input as ExecuteInput).action, result);
        else this.escalated({ ...(q.input as EnvelopeInput).action, agent_id: (q.input as EnvelopeInput).agent.id }, result);
        let outcome: ReplayOutcome = { ran: false };
        if (result.proceed && q.run) {
          try { outcome = { ran: true, value: await q.run(result) }; } catch (error) { outcome = { ran: true, error }; }
          report.ran++;
        }
        await Promise.resolve(this.o.onReplayed?.(q.entry, result, outcome)).catch(() => undefined);
      }
      report.remaining = this.queue.length;
      if (!report.remaining) {
        this.queueTries = 0;
        if (this.queueTimer) clearTimeout(this.queueTimer);
        this.queueTimer = null;
      }
      return report;
    })();
    try { return await this.replaying; } finally { this.replaying = null; }
  }

  /** The actions queued for replay, oldest first. */
  heldQueue(): HeldEntry[] {
    return this.queue.map((q) => ({ ...q.entry }));
  }

  /** The actions held for a person: never replayed automatically. A person decides; dismissHeld() clears one. */
  heldForPerson(): HeldEntry[] {
    return this.person.map((e) => ({ ...e }));
  }

  /** Clear an action held for a person (after a person has dealt with it). It does not run it. */
  dismissHeld(id: string): boolean {
    const n = this.person.length;
    this.person = this.person.filter((e) => e.id !== id);
    return this.person.length < n;
  }
}

/** What one replay did. */
export interface ReplayReport { decided: number; ran: number; expired: number; remaining: number }

// --- adapters: the gate in front of a tool ----------------------------------------------------------------------

export interface GateFor<A> {
  xnt: Xnt;
  /** How a call becomes a gate request (POST /v1/gate). */
  describe?: (args: A) => Omit<ExecuteInput, 'nonce'>;
  /** Or: how a call becomes an Agent Action Envelope (POST /v1/agent-actions). Used instead of describe when given. */
  envelope?: (args: A) => EnvelopeInput;
  /** What the tool returns instead, when it must not run. */
  refused?: (r: ExecuteResult) => unknown;
}
const refusedDefault = (r: ExecuteResult) => ({ refused: true, decision: r.decision, reasons: r.reasons, receipt_url: r.receipt_url, ...(r.held ? { held: r.held } : {}) });
/** Ask, the envelope way when the adapter has one, otherwise the gate request way. */
async function ask<A>(g: GateFor<A>, args: A, run?: (r: ExecuteResult) => Promise<unknown>): Promise<ExecuteResult> {
  if (g.envelope) return g.xnt.declare(g.envelope(args), { run });
  if (!g.describe) throw new Error('Give the adapter describe (a gate request) or envelope (an Agent Action Envelope).');
  return g.xnt.execute(g.describe(args), { run });
}

const b64url = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
/** The compact headers a downstream API checks with @xyntherium/gate-executor's verifyActionHeaders (docs/protocol.md). */
export function actionHeaders(ref: { id: string; envelope_hash: string; agent_id: string }, token: unknown, receipt?: string | null, delegation?: string | null): Record<string, string> {
  return {
    'xyn-action': `v=0; id=${ref.id}; envelope=${ref.envelope_hash}; agent=${ref.agent_id}`,
    'xyn-action-token': b64url(jcs(token)),
    ...(receipt ? { 'xyn-receipt': receipt } : {}),
    ...(delegation ? { 'xyn-delegation': delegation } : {}),
  };
}

/** Any async function, behind the gate: `withGate(fn, gate)`. The token is passed to the function as its last argument. */
export function withGate<A, R>(fn: (args: A, token: unknown) => Promise<R>, g: GateFor<A>): (args: A) => Promise<R | unknown> {
  return async (args: A) => {
    const r = await ask(g, args, (d) => fn(args, d.token));
    return r.proceed ? fn(args, r.token) : (g.refused ?? refusedDefault)(r);
  };
}

/** Vercel AI SDK: wrap a tool ({ description, parameters | inputSchema, execute }) so its execute asks the gate first. */
export function gateVercelTool<T extends { execute?: (args: any, opts?: any) => Promise<any> }, A = Parameters<NonNullable<T['execute']>>[0]>(tool: T, g: GateFor<A>): T { // eslint-disable-line @typescript-eslint/no-explicit-any
  const run = tool.execute;
  if (!run) return tool;
  const call = (args: A, opts: unknown, r: ExecuteResult) => run(args, { ...(opts as object), xyntheriumToken: r.token, xyntheriumHeaders: r.headers ?? null });
  return { ...tool, execute: async (args: A, opts?: unknown) => { const r = await ask(g, args, (d) => call(args, opts, d)); return r.proceed ? call(args, opts, r) : (g.refused ?? refusedDefault)(r); } };
}

/** OpenAI Agents SDK: wrap the config passed to tool({ name, description, parameters, execute }). */
export function gateOpenAIAgentsTool<T extends { execute: (input: any, ctx?: any) => Promise<any> }, A = Parameters<T['execute']>[0]>(config: T, g: GateFor<A>): T { // eslint-disable-line @typescript-eslint/no-explicit-any
  return { ...config, execute: async (input: A, ctx?: unknown) => { const r = await ask(g, input, () => config.execute(input, ctx)); return r.proceed ? config.execute(input, ctx) : JSON.stringify((g.refused ?? refusedDefault)(r)); } };
}

/** LangGraph: a node (state, config) => update, behind the gate. A refused node returns { xyntherium: <decision> }. */
export function gateLangGraphNode<S, U>(node: (state: S, config?: unknown) => Promise<U>, g: GateFor<S>): (state: S, config?: unknown) => Promise<U | { xyntherium: unknown }> {
  return async (state: S, config?: unknown) => {
    // A LangGraph node's update belongs to the run that called it: a refused node is not replayed into a later run.
    const r = await ask(g, state);
    return r.proceed ? node(state, config) : { xyntherium: (g.refused ?? refusedDefault)(r) };
  };
}

/**
 * MCP middleware: put the gate in front of an MCP server's tool handler. Each call is asked first (a gate request or
 * an Agent Action Envelope, as the adapter says); when it must not run, the tool answers an MCP error result and the
 * handler is never called. Unreachable gate: the client's hold-and-replay rules decide (a queued call runs later only
 * if its real decision allows it).
 */
export function gateMcpTool<A, R>(handler: (args: A, extra: unknown, token: unknown) => Promise<R>, g: GateFor<A>): (args: A, extra?: unknown) => Promise<R | { isError: true; content: { type: 'text'; text: string }[]; structuredContent: unknown }> {
  return async (args: A, extra?: unknown) => {
    const r = await ask(g, args, (d) => handler(args, extra, d.token));
    if (!r.proceed) return { isError: true, content: [{ type: 'text', text: `Not run: the gate answered ${r.decision} (${r.reasons.map((x) => x.code).join(', ') || 'no reason given'}).` }], structuredContent: (g.refused ?? refusedDefault)(r) };
    return handler(args, extra, r.token);
  };
}
