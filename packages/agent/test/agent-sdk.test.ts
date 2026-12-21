// Copied from the source repository's tests/gate/agent-sdk.test.ts by scripts/export-public.mjs. Do not edit here.
/**
 * @xyntherium/agent (round 3, phase E): xnt.execute against a fake gate; fail behavior per class (money always
 * fails closed); hold and replay; the adapters for the Vercel AI SDK, the OpenAI Agents SDK and
 * LangGraph run the tool only when the gate says so.
 */
import { describe, expect, it, vi } from 'vitest';
import { gateLangGraphNode, gateMcpTool, gateOpenAIAgentsTool, gateVercelTool, withGate, Xnt, type ExecuteInput } from '../src/index';

const answer = (o: Record<string, unknown>, status = 200) => vi.fn(async () => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } }));
const input = (action = 'email.send'): ExecuteInput => ({ action: { principal: 'agent:a', action, target: 't', parameters: { amount: 10 }, scope: ['s'] }, policy: { rules: [] } });
const down = vi.fn(async () => {
  throw new Error('ECONNREFUSED');
});
/** The heartbeat answers (once reachable), and everything else is down. */
const heartbeatThenDown = (o: Record<string, unknown> = {}) =>
  vi.fn(async (url: string) => {
    if (String(url).endsWith('/v1/gate/heartbeat')) return new Response(JSON.stringify({ object: 'gate.heartbeat', at: new Date().toISOString(), ttl_seconds: 60, safe_mode: false, safe_mode_classes: [], ...o }), { status: 200 });
    throw new Error('ECONNREFUSED');
  });

describe('xnt.execute', () => {
  it('sends one gate request with a fresh nonce, and in shadow mode proceeds whatever it decided', async () => {
    const f = answer({ decision: 'HOLD', mode: 'shadow', reasons: [{ code: 'evidence_missing' }], token: null, receipt_url: '/r/1' });
    const r = await new Xnt({ apiKey: 'k', retry: false, fetch: f as never }).execute(input());
    expect(r).toMatchObject({ proceed: true, decision: 'HOLD', mode: 'shadow', receipt_url: '/r/1' });
    const body = JSON.parse((f.mock.calls[0] as unknown as [string, RequestInit])[1].body as string);
    expect(body.nonce).toMatch(/^[0-9a-f]{36}$/);
    expect((f.mock.calls[0] as unknown as [string])[0]).toBe('https://www.xyntherium.com/v1/gate');
  });

  it('in enforce mode proceeds only on ALLOW with a token', async () => {
    expect((await new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'ALLOW', mode: 'enforce', token: { claims: {} } }) as never }).execute(input())).proceed).toBe(true);
    expect((await new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'ALLOW', mode: 'enforce', token: null }) as never }).execute(input())).proceed).toBe(false);
    expect((await new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'BLOCK', mode: 'enforce' }) as never }).execute(input())).proceed).toBe(false);
  });

  it('a repeat of a live instruction (gate-1.19.0): HOLD, INSTRUCTION_SPENT, does not proceed, says why, and is not asked again', async () => {
    const f = answer({ decision: 'HOLD', mode: 'enforce', decision_id: 'd-9', reasons: [{ code: 'INSTRUCTION_SPENT', decision: 'HOLD', detail: 'The same action under the same authority was already done with another token, and it is still live.' }], resolve: [{ code: 'INSTRUCTION_SPENT', needed: { instruction: 'FIRST_DONE_OR_NEW_ACTION' } }], token: null, receipt_url: '/r/9' });
    const r = await new Xnt({ apiKey: 'k', fetch: f as never }).execute(input('escrow_release'));
    expect(r).toMatchObject({ proceed: false, decision: 'HOLD', mode: 'enforce', reasons: [{ code: 'INSTRUCTION_SPENT' }] });
    // A decision is an answer: the default retry is for no answer at all, never for a HOLD.
    expect(f).toHaveBeenCalledTimes(1);
  });

  it('fails closed for every action class when the gate is unreachable, slow or failing (owner’s decision of 2026-12-08)', async () => {
    for (const cls of ['email.send', 'crm.update', 'refund.issue', 'escrow_release']) {
      expect(await new Xnt({ apiKey: 'k', retry: false, fetch: down as never }).execute(input(cls)), cls).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', mode: 'offline', reasons: [{ code: 'GATE_UNREACHABLE' }], offline: null });
      expect(await new Xnt({ apiKey: 'k', retry: false, fetch: answer({}, 503) as never }).execute(input(cls)), cls).toMatchObject({ proceed: false, reasons: [{ code: 'GATE_UNREACHABLE' }] });
    }
    // Slow: past the client's time budget is unreachable, and held.
    const slow = vi.fn((_u: string, init: RequestInit) => new Promise<Response>((_res, rej) => init.signal?.addEventListener('abort', () => rej(new Error('aborted')))));
    expect(await new Xnt({ apiKey: 'k', retry: false, fetch: slow as never, timeoutMs: 20 }).execute(input('email.send'))).toMatchObject({ proceed: false, decision: 'UNAVAILABLE' });
  });

  it('the fail-open option is gone: asking for it is a configuration error, never ignored, and a fresh heartbeat changes nothing', async () => {
    expect(() => new Xnt({ apiKey: 'k', retry: false, failOpen: ['email'] } as never)).toThrow(/every action class fails closed/);
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: heartbeatThenDown() as never });
    expect((await x.heartbeat()).ok).toBe(true);
    expect(x.heartbeatState().fresh).toBe(true);
    expect(await x.execute(input('email.send'))).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', reasons: [{ code: 'GATE_UNREACHABLE' }] });
  });
});

describe('the heartbeat reports; it allows nothing', () => {
  it('fresh after contact, stale after the window or the gate’s shorter TTL, never fresh without contact', async () => {
    let t = Date.parse('2026-12-08T12:00:00Z');
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: heartbeatThenDown({ ttl_seconds: 30 }) as never, now: () => new Date(t), heartbeatMaxAgeMs: 60_000 });
    expect(x.heartbeatState()).toMatchObject({ fresh: false, last_contact: null });
    await x.heartbeat();
    expect(x.heartbeatState().fresh).toBe(true);
    t += 31_000;
    expect(x.heartbeatState().fresh).toBe(false);
  });
  it('safe mode is believed off only when the heartbeat says false in so many words; a failed heartbeat changes nothing but the age', async () => {
    for (const hb of [{ safe_mode: true }, { safe_mode: 'no' }, { safe_mode: undefined }]) {
      const x = new Xnt({ apiKey: 'k', retry: false, fetch: heartbeatThenDown(hb) as never });
      await x.heartbeat();
      expect(x.heartbeatState().safe_mode).toBe(true);
    }
    const y = new Xnt({ apiKey: 'k', retry: false, fetch: down as never });
    expect((await y.heartbeat()).ok).toBe(false);
    expect(y.heartbeatState().fresh).toBe(false);
  });
  it('with the gate reachable, its answer stands whatever the heartbeat says', async () => {
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'BLOCK', mode: 'enforce', reasons: [{ code: 'policy_deny' }] }) as never });
    expect((await x.execute(input('email.send'))).proceed).toBe(false);
  });
});

describe('hold and replay (owner’s decision of 2026-12-09): nothing runs without a decision', () => {
  const plain = (action: string, nonce?: string): ExecuteInput => ({ action: { principal: 'agent:a', action, target: 't', parameters: { to: 'x' }, scope: ['s'] }, policy: { rules: [] }, ...(nonce ? { nonce } : {}) });
  /** A gate that is down until up() is called, then answers with decide(body). */
  const flaky = (decide: (body: Record<string, unknown>) => Record<string, unknown>) => {
    let isUp = false;
    const f = vi.fn(async (url: string, init?: RequestInit) => {
      if (!isUp) throw new Error('ECONNREFUSED');
      if (String(url).endsWith('/v1/gate/heartbeat')) return new Response(JSON.stringify({ object: 'gate.heartbeat', ttl_seconds: 60, safe_mode: false }), { status: 200 });
      return new Response(JSON.stringify(decide(JSON.parse(String(init?.body)))), { status: 200 });
    });
    return { f, up: () => { isUp = true; } };
  };

  it('a replayable class is queued, then gets a real decision in order with its original nonce, and runs only if allowed', async () => {
    const g = flaky((b) => ((b.action as { target: string }).target === 'deny' ? { decision: 'BLOCK', mode: 'enforce' } : { decision: 'ALLOW', mode: 'enforce', token: { n: b.nonce } }));
    const seen: { id: string; decision: string; ran: boolean }[] = [];
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: g.f as never, replayable: ['email', 'crm'], autoReplay: false, onReplayed: (e, r, o) => { seen.push({ id: e.id, decision: r.decision, ran: o.ran }); } });
    const ran: string[] = [];
    const a = await x.execute(plain('email.send', 'n1'), { run: async () => ran.push('n1') });
    const denied = plain('crm.update', 'n2');
    denied.action.target = 'deny';
    const b = await x.execute(denied, { run: async () => ran.push('n2') });
    const c = await x.execute(plain('email.send', 'n3'), { run: async () => ran.push('n3') });
    for (const r of [a, b, c]) expect(r).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', reasons: [{ code: 'GATE_UNREACHABLE' }], held: { kind: 'queued' } });
    expect(ran).toEqual([]);
    expect(x.heldQueue().map((e) => e.id)).toEqual(['held_n1', 'held_n2', 'held_n3']);
    // Still down: nothing is decided, nothing runs, the order holds.
    expect(await x.replayHeld()).toEqual({ decided: 0, ran: 0, expired: 0, remaining: 3 });
    g.up();
    expect(await x.replayHeld()).toEqual({ decided: 3, ran: 2, expired: 0, remaining: 0 });
    expect(ran).toEqual(['n1', 'n3']);
    expect(seen).toEqual([{ id: 'held_n1', decision: 'ALLOW', ran: true }, { id: 'held_n2', decision: 'BLOCK', ran: false }, { id: 'held_n3', decision: 'ALLOW', ran: true }]);
    const replayedNonces = g.f.mock.calls.filter((c) => !String(c[0]).endsWith('heartbeat') && (c[1] as RequestInit | undefined)?.body).slice(-3).map((c) => JSON.parse(String((c[1] as RequestInit).body)).nonce);
    expect(replayedNonces).toEqual(['n1', 'n2', 'n3']);
  });

  it('S3 (commit window, step 5): an answer lost after the gate decided is replayed with the nonce the SDK generated, so the gate decides once', async () => {
    // A gate that records each decision by nonce, and answers a nonce it has seen with that same decision (the gate's
    // idempotency). The first answer is lost after the decision was made: a timeout, as the caller sees it.
    const decided = new Map<string, Record<string, unknown>>();
    let lose = true;
    const f = vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).endsWith('/v1/gate/heartbeat')) return new Response(JSON.stringify({ object: 'gate.heartbeat', ttl_seconds: 60, safe_mode: false }), { status: 200 });
      const b = JSON.parse(String(init?.body)) as { nonce: string };
      if (!decided.has(b.nonce)) decided.set(b.nonce, { decision: 'ALLOW', mode: 'enforce', decision_id: `d-${decided.size + 1}`, token: { n: b.nonce } });
      if (lose) {
        lose = false;
        throw new Error('The operation was aborted due to timeout');
      }
      return new Response(JSON.stringify(decided.get(b.nonce)), { status: 200 });
    });
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: f as never, replayable: ['email'], autoReplay: false });
    const ran: string[] = [];
    const first = await x.execute(plain('email.send'), { run: async (r) => ran.push(String(r.decision_id)) });
    expect(first).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', reasons: [{ code: 'GATE_UNREACHABLE' }], held: { kind: 'queued' } });
    expect(await x.replayHeld()).toMatchObject({ decided: 1, ran: 1 });
    const nonces = f.mock.calls.filter((c) => !String(c[0]).endsWith('heartbeat')).map((c) => (JSON.parse(String((c[1] as RequestInit).body)) as { nonce: string }).nonce);
    expect(nonces).toHaveLength(2);
    expect(nonces[0]).toMatch(/^[0-9a-f]{36}$/);
    expect(nonces[1]).toBe(nonces[0]);
    expect(decided.size).toBe(1);
    expect(ran).toEqual(['d-1']);
  });

  it('idempotency_key (owner\'s brief 2026-12-15, item 2): sent with every request for the action; the decision already made for it never proceeds, in any mode', async () => {
    const KEY = 'order-88123:refund';
    const bodies: Record<string, unknown>[] = [];
    const answers = [
      { decision: 'ALLOW', mode: 'shadow', decision_id: 'd-1', token: null },
      { decision: 'ALLOW', mode: 'shadow', decision_id: 'd-1', token: null, replayed: true, idempotency: { replayed: true, decision_id: 'd-1', token: 'none', token_expires_at: null } },
      { decision: 'ALLOW', mode: 'enforce', decision_id: 'd-2', token: null, replayed: true, idempotency: { replayed: true, decision_id: 'd-2', token: 'spent', token_expires_at: '2026-12-15T05:10:00.000Z' } },
      // A nonce replay without a key is answered as before.
      { decision: 'ALLOW', mode: 'shadow', decision_id: 'd-3', token: null, replayed: true },
    ];
    const f = vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).endsWith('/v1/gate/heartbeat')) return new Response(JSON.stringify({ object: 'gate.heartbeat', ttl_seconds: 60, safe_mode: false }), { status: 200 });
      bodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return new Response(JSON.stringify(answers[bodies.length - 1]), { status: 200 });
    });
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: f as never });
    const input: ExecuteInput = { ...plain('email.send'), idempotency_key: KEY };
    expect(await x.execute(input)).toMatchObject({ proceed: true, decision: 'ALLOW' });
    const again = await x.execute(input);
    expect(again).toMatchObject({ proceed: false, decision: 'ALLOW', idempotency: { decision_id: 'd-1', token: 'none' } });
    expect(await x.execute(input)).toMatchObject({ proceed: false, idempotency: { decision_id: 'd-2', token: 'spent' } });
    const plainAgain = await x.execute(plain('email.send'));
    expect(plainAgain).toMatchObject({ proceed: true });
    expect(plainAgain.idempotency).toBeUndefined();
    expect(bodies.map((b) => b.idempotency_key)).toEqual([KEY, KEY, KEY, undefined]);
    expect(new Set(bodies.map((b) => b.nonce)).size).toBe(4);
  });

  it('money and irreversible actions are held for a person and never replayed, whatever the configuration says', async () => {
    expect(() => new Xnt({ apiKey: 'k', retry: false, replayable: ['refund'] })).toThrow(/held for a person/);
    expect(() => new Xnt({ apiKey: 'k', retry: false, replayable: ['delete_user'] })).toThrow(/held for a person/);
    const g = flaky(() => ({ decision: 'ALLOW', mode: 'enforce', token: {} }));
    const person: string[] = [];
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: g.f as never, replayable: ['docs', 'email'], autoReplay: false, onHeldForPerson: (e) => { person.push(e.action); } });
    const ran: string[] = [];
    // A money amount in the parameters, an irreversible verb, a class not named replayable, a money class.
    const money = { ...plain('email.send', 'm1'), action: { ...plain('email.send').action, parameters: { amount: 5, currency: 'USD' } } };
    for (const i of [money, plain('docs.delete', 'm2'), plain('ticket.close', 'm3'), plain('payout.send', 'm4')]) {
      expect(await x.execute(i, { run: async () => ran.push(String(i.nonce)) })).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', held: { kind: 'person', expires_at: null } });
    }
    await Promise.resolve();
    expect(person).toEqual(['email.send', 'docs.delete', 'ticket.close', 'payout.send']);
    expect(x.heldQueue()).toEqual([]);
    g.up();
    expect(await x.replayHeld()).toEqual({ decided: 0, ran: 0, expired: 0, remaining: 0 });
    expect(ran).toEqual([]);
    expect(x.heldForPerson().map((e) => e.id)).toEqual(['held_m1', 'held_m2', 'held_m3', 'held_m4']);
    expect(x.dismissHeld('held_m2')).toBe(true);
    expect(x.heldForPerson()).toHaveLength(3);
  });

  it('a queued action that waited past the limit (15 minutes by default) expires and never runs', async () => {
    let t = Date.parse('2026-12-09T12:00:00Z');
    const g = flaky(() => ({ decision: 'ALLOW', mode: 'enforce', token: {} }));
    const seen: string[] = [];
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: g.f as never, now: () => new Date(t), replayable: ['email'], autoReplay: false, onReplayed: (e, r) => { seen.push(`${e.id}:${r.reasons[0]?.code ?? r.decision}`); } });
    const ran: string[] = [];
    const first = await x.execute(plain('email.send', 'e1'), { run: async () => ran.push('e1') });
    expect(first.held?.expires_at).toBe('2026-12-09T12:15:00.000Z');
    t += 10 * 60_000;
    await x.execute(plain('email.send', 'e2'), { run: async () => ran.push('e2') });
    t += 5 * 60_000 + 1;
    g.up();
    expect(await x.replayHeld()).toEqual({ decided: 1, ran: 1, expired: 1, remaining: 0 });
    expect(ran).toEqual(['e2']);
    expect(seen).toEqual(['held_e1:HELD_EXPIRED', 'held_e2:ALLOW']);
    expect(() => new Xnt({ apiKey: 'k', retry: false, maxHoldMs: 61 * 60_000 })).toThrow(/at most/);
  });

  it('replays by itself when the gate answers again (a heartbeat or any request), and an adapter runs the tool then', async () => {
    const g = flaky(() => ({ decision: 'ALLOW', mode: 'enforce', token: { ok: 1 } }));
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: g.f as never, replayable: ['email'] });
    const send = vi.fn(async (_a: { to: string }, token: unknown) => ({ sent: true, token }));
    const tool = withGate(send, { xnt: x, describe: (a: { to: string }) => ({ action: { principal: 'agent:a', action: 'email.send', target: a.to, parameters: { to: a.to }, scope: ['s'] }, policy: { rules: [] } }) });
    expect(await tool({ to: 'a@example.com' })).toMatchObject({ refused: true, decision: 'UNAVAILABLE', held: { kind: 'queued' } });
    expect(send).not.toHaveBeenCalled();
    g.up();
    await x.heartbeat();
    await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(1));
    expect(send.mock.calls[0]).toEqual([{ to: 'a@example.com' }, { ok: 1 }]);
    expect(x.heldQueue()).toEqual([]);
  });
});

describe('the MCP middleware', () => {
  const describe_ = (args: { to: string }) => ({ action: { principal: 'agent:mail', action: 'email.send', target: args.to, parameters: args, scope: ['mail'] }, policy: { rules: [] } });
  it('runs the handler only when the gate allows, with the token; otherwise an MCP error result', async () => {
    const handler = vi.fn(async (_a: { to: string }, _e: unknown, token: unknown) => ({ content: [{ type: 'text', text: 'sent' }], token }));
    const allow = new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'ALLOW', mode: 'enforce', token: { claims: { jti: 'j' } } }) as never });
    expect(await gateMcpTool(handler, { xnt: allow, describe: describe_ })({ to: 'a' })).toMatchObject({ token: { claims: { jti: 'j' } } });
    const deny = new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'HOLD', mode: 'enforce', reasons: [{ code: 'evidence_stale' }] }) as never });
    const r = (await gateMcpTool(handler, { xnt: deny, describe: describe_ })({ to: 'a' })) as { isError?: boolean; content: { text: string }[] };
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toContain('HOLD (evidence_stale)');
    // The gate down and never heard from: closed, the handler not called.
    const quiet = new Xnt({ apiKey: 'k', retry: false, fetch: down as never });
    expect(await gateMcpTool(handler, { xnt: quiet, describe: describe_ })({ to: 'a' })).toMatchObject({ isError: true });
    expect(handler).toHaveBeenCalledTimes(1);
  });
});

describe('the adapters', () => {
  const deny = () => new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'BLOCK', mode: 'enforce', reasons: [{ code: 'policy_deny' }] }) as never });
  const allow = () => new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'ALLOW', mode: 'enforce', token: { claims: { jti: 'j' } } }) as never });
  const describe_ = (args: { to: string }) => ({ action: { principal: 'agent:mail', action: 'email.send', target: args.to, parameters: args, scope: ['mail'] }, policy: { rules: [] } });

  it('Vercel AI SDK tool: execute runs only when allowed, and gets the token', async () => {
    const run = vi.fn(async (_a: { to: string }, o?: { xyntheriumToken?: unknown }) => ({ sent: true, token: o?.xyntheriumToken }));
    expect(await gateVercelTool({ description: 'send', execute: run }, { xnt: allow(), describe: describe_ }).execute!({ to: 'a@b.c' })).toEqual({ sent: true, token: { claims: { jti: 'j' } } });
    expect(await gateVercelTool({ description: 'send', execute: run }, { xnt: deny(), describe: describe_ }).execute!({ to: 'a@b.c' })).toMatchObject({ refused: true, decision: 'BLOCK' });
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('OpenAI Agents SDK tool config, a LangGraph node, and any function', async () => {
    const exec = vi.fn(async (_i: { to: string }) => 'sent');
    expect(await gateOpenAIAgentsTool({ name: 'send', execute: exec }, { xnt: deny(), describe: describe_ }).execute({ to: 'x' })).toMatch(/"refused":true/);
    expect(exec).not.toHaveBeenCalled();
    const node = vi.fn(async () => ({ done: true }));
    expect(await gateLangGraphNode(node, { xnt: allow(), describe: describe_ })({ to: 'x' })).toEqual({ done: true });
    expect(await gateLangGraphNode(node, { xnt: deny(), describe: describe_ })({ to: 'x' })).toMatchObject({ xyntherium: { refused: true } });
    const fn = vi.fn(async (_a: { to: string }, token: unknown) => token);
    expect(await withGate(fn, { xnt: allow(), describe: describe_ })({ to: 'x' })).toEqual({ claims: { jti: 'j' } });
  });
});

describe('the Python agent SDK', () => {
  it('passes its own tests against a fake gate', async () => {
    const { execFileSync } = await import('node:child_process');
    expect(execFileSync('python3', ['-I', 'packages/agent-py/tests/test_agent.py'], { encoding: 'utf8' }).trim()).toBe('ok');
  });
});

describe('approvals r6, B2 and B7: onEscalate, and what a restart drops', () => {
  it('onEscalate fires on an ESCALATE answer, in this process, with the full action (parameters included); not on any other answer', async () => {
    const seen: unknown[] = [];
    const f = answer({ decision: 'ESCALATE', decision_id: '0b5f0c2a-1111-4111-8111-000000000001', mode: 'enforce', reasons: [{ code: 'policy_needs_approval', detail: 'A person approves.' }], resolve: [{ code: 'policy_needs_approval', needed: { approval: 'PERSON' } }], token: null, receipt_url: '/r/9' });
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: f as never, onEscalate: (e) => void seen.push(e) });
    const inp: ExecuteInput = { action: { principal: 'agent:p', action: 'payout.send', target: 'vendor:7', parameters: { amount: 400, currency: 'USD', payee: 'ACME Ltd' }, scope: ['s'] }, policy: { rules: [] } };
    const r = await x.execute(inp);
    expect(r).toMatchObject({ proceed: false, decision: 'ESCALATE', decision_id: '0b5f0c2a-1111-4111-8111-000000000001' });
    expect(seen).toEqual([{ decision_id: '0b5f0c2a-1111-4111-8111-000000000001', action: inp.action, reasons: [{ code: 'policy_needs_approval', detail: 'A person approves.' }], resolve: [{ code: 'policy_needs_approval', needed: { approval: 'PERSON' } }], receipt_url: '/r/9', mode: 'enforce', answer_within_seconds: 86_400 }]);
    for (const d of ['ALLOW', 'HOLD', 'BLOCK', 'UNKNOWN']) await new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: d, mode: 'enforce' }) as never, onEscalate: (e) => void seen.push(e) }).execute(inp);
    expect(seen).toHaveLength(1);
    // A callback that throws changes nothing.
    const thrown = await new Xnt({ apiKey: 'k', retry: false, fetch: answer({ decision: 'ESCALATE', mode: 'enforce' }) as never, onEscalate: () => { throw new Error('boom'); } }).execute(inp);
    expect(thrown.decision).toBe('ESCALATE');
  });

  it('declare(): an ESCALATE from the envelope path fires it too, with the agent named', async () => {
    const seen: { action: { agent_id?: string; parameters: unknown } }[] = [];
    const f = answer({ id: 'aa', state: 'DECIDED', envelope_hash: 'h', agent_id: 'agt_1', decision: 'ESCALATE', mode: 'enforce', gate: { decision_id: 'd1', reasons: [{ code: 'policy_needs_approval' }], resolve: [] }, stages: [], receipts: {} });
    await new Xnt({ apiKey: 'k', retry: false, fetch: f as never, onEscalate: (e) => void seen.push(e as never) }).declare({ agent: { id: 'agt_1' }, action: { action: 'payout.send', target: 'vendor:7', parameters: { amount: 400 }, scope: ['s'] } });
    expect(seen[0]).toMatchObject({ action: { agent_id: 'agt_1', parameters: { amount: 400 } } });
  });

  it('a restart drops what is held (unchanged); at exit, onDropped gets every held entry, or one warning line is logged', async () => {
    const once = vi.spyOn(process, 'once');
    const dropped: unknown[] = [];
    const x = new Xnt({ apiKey: 'k', retry: false, fetch: down as never, replayable: ['email'], onDropped: (e) => void dropped.push(...e) });
    // A reversible class with no amount: queued. (input() carries an amount, which makes any action money.)
    await x.execute({ ...input('email.send'), action: { ...input('email.send').action, parameters: { to: 'a@example.com' } } });
    await x.execute({ ...input('refund.issue'), action: { ...input('refund.issue').action, parameters: { amount: 5 } } });
    // One exit listener for the whole module, however many clients hold something (at most one, made by the first).
    expect(once.mock.calls.filter((c) => c[0] === 'exit').length).toBeLessThanOrEqual(1);
    await new Xnt({ apiKey: 'k', retry: false, fetch: down as never }).execute(input('refund.issue'));
    expect(once.mock.calls.filter((c) => c[0] === 'exit').length).toBeLessThanOrEqual(1);
    const entries = x.dropOnExit();
    expect(entries.map((e) => e.kind).sort()).toEqual(['person', 'queued']);
    expect(dropped).toEqual(entries);
    // Nothing ran, and the held lists are as they were: the exit hook reports, it changes nothing.
    expect(x.heldForPerson()).toHaveLength(1);
    once.mockRestore();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const y = new Xnt({ apiKey: 'k', retry: false, fetch: down as never });
    await y.execute(input('refund.issue'));
    y.dropOnExit();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0][0])).toMatch(/exiting with 1 held action, dropped and never run/);
    warn.mockClear();
    new Xnt({ apiKey: 'k' }).dropOnExit();
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });
});

describe('asking again when the gate can’t decide (Money Release Path, Part 10)', () => {
  const pay: ExecuteInput = { action: { principal: 'agent:a', action: 'payout.send', target: 'vendor:7', parameters: { amount: 400, currency: 'USD' }, scope: ['s'] }, policy: { rules: [] }, idempotency_key: 'order-77' };
  const no = (after?: string, body: object = { decision: 'UNAVAILABLE' }) => new Response(JSON.stringify(body), { status: 503, headers: after ? { 'Retry-After': after } : {} });
  const yes = () => new Response(JSON.stringify({ decision: 'ALLOW', mode: 'enforce', decision_id: 'd', token: { t: 1 } }), { status: 200 });
  /** A gate that gives these answers in turn, the last one for good. */
  const gate = (...answers: (() => Response)[]) => {
    const waits: number[] = [];
    const f = vi.fn(async (_u: string, _i?: RequestInit) => answers[Math.min(f.mock.calls.length, answers.length) - 1]());
    return { f, waits, sent: () => f.mock.calls.map((c) => JSON.parse(String(c[1]?.body)) as Record<string, unknown>), o: { apiKey: 'k', fetch: f as never, sleep: async (ms: number) => void waits.push(ms) } };
  };

  it('the same nonce and idempotency key each time, also for money, until it decides', async () => {
    const g = gate(() => no(), () => { throw new Error('ECONNRESET'); }, () => new Response('gone', { status: 504 }), yes);
    expect(await new Xnt(g.o).execute(pay)).toMatchObject({ proceed: true, decision: 'ALLOW', mode: 'enforce' });
    expect(g.sent()).toHaveLength(4);
    expect(new Set(g.sent().map((b) => JSON.stringify(b))).size).toBe(1);
    expect(g.sent()[0]).toMatchObject({ idempotency_key: 'order-77', nonce: expect.stringMatching(/^[0-9a-f]{36}$/) });
  });
  it('still deciding this nonce (409) is asked again; a decision, a refusal or a bad request is not', async () => {
    const busy = () => new Response(JSON.stringify({ error: { code: 'idempotency_in_progress' } }), { status: 409 });
    expect((await new Xnt(gate(busy, yes).o).execute(pay)).proceed).toBe(true);
    for (const [status, body] of [[200, { decision: 'HOLD', mode: 'enforce' }], [200, { decision: 'BLOCK', mode: 'enforce' }], [400, { error: { code: 'bad_request' } }], [409, { error: { code: 'idempotency_conflict' } }], [429, { error: { code: 'quota_exceeded' } }]] as const) {
      const g = gate(() => new Response(JSON.stringify(body), { status }));
      expect((await new Xnt(g.o).execute(pay)).proceed).toBe(false);
      expect(g.sent(), `${status}`).toHaveLength(1);
    }
  });
  it('waits a random time that grows, and never less than Retry-After; one that doesn’t fit the budget ends it', async () => {
    const rnd = vi.spyOn(Math, 'random').mockReturnValue(0.999);
    const g = gate(() => no());
    expect(await new Xnt(g.o).execute(pay)).toMatchObject({ proceed: false, decision: 'UNAVAILABLE', mode: 'offline', held: { kind: 'person' } });
    expect(g.waits.map(Math.round)).toEqual([250, 500, 999]);
    const told = gate(() => no('3'), yes);
    await new Xnt(told.o).execute(pay);
    expect(told.waits[0]).toBeGreaterThanOrEqual(3_000);
    const long = gate(() => no('60'), yes);
    expect((await new Xnt(long.o).execute(pay)).decision).toBe('UNAVAILABLE');
    expect([long.waits, long.sent().length]).toEqual([[], 1]);
    rnd.mockReturnValue(0);
    const z = gate(() => no());
    await new Xnt(z.o).execute(pay);
    expect(z.waits).toEqual([0, 0, 0]);
    rnd.mockRestore();
  });
  it('the client’s own budget: a gate that stays down gets about one retry in ten requests, not four tries for each', async () => {
    const g = gate(() => no());
    const x = new Xnt(g.o);
    for (let i = 0; i < 200; i++) await x.execute(pay);
    // Ten to start with, and a tenth of one for each request.
    expect(g.sent().length - 200).toBeGreaterThanOrEqual(25);
    expect(g.sent().length - 200).toBeLessThanOrEqual(30);
  });
  it('bad settings are refused; false asks once', async () => {
    for (const retry of [{ attempts: 0 }, { attempts: 11 }, { attempts: 1.5 }, { baseMs: 0 }, { maxMs: 1 }, { budgetMs: 121_000 }]) expect(() => new Xnt({ apiKey: 'k', retry }), JSON.stringify(retry)).toThrow(/retry/);
    const g = gate(() => no());
    await new Xnt({ ...g.o, retry: false }).execute(pay);
    expect(g.sent()).toHaveLength(1);
  });
  it('the queue asks again by itself, later each time, and stops when it is empty', async () => {
    vi.useFakeTimers();
    const rnd = vi.spyOn(Math, 'random').mockReturnValue(0.5);
    try {
      let up = false;
      const at: number[] = [];
      const f = vi.fn(async () => (at.push(Date.now()), up ? yes() : no()));
      const ran: string[] = [];
      const x = new Xnt({ apiKey: 'k', fetch: f as never, retry: false, replayable: ['email'] });
      const t0 = Date.now();
      await x.execute({ ...pay, action: { ...pay.action, action: 'email.send', parameters: { to: 'x' } } }, { run: async () => ran.push('email') });
      await vi.advanceTimersByTimeAsync(5_000);
      await vi.advanceTimersByTimeAsync(7_500);
      await vi.advanceTimersByTimeAsync(12_500);
      expect(at.map((t) => t - t0)).toEqual([0, 5_000, 12_500, 25_000]);
      up = true;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(ran).toEqual(['email']);
      const n = f.mock.calls.length;
      await vi.advanceTimersByTimeAsync(600_000);
      expect(f.mock.calls.length).toBe(n);
      expect(x.heldQueue()).toEqual([]);
    } finally {
      rnd.mockRestore();
      vi.useRealTimers();
    }
  });
});
