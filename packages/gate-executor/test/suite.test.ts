/**
 * The frozen token suite through both executors: bench/gate-tokens/cases.json (550 cases signed with test keys from a
 * public label, never production keys; built once on 2026-12-08). Every control is accepted and every attack refused,
 * as the suite expects, and the TypeScript and Python packages give the same refusal code on every case.
 *
 * This file is in the package, so it runs both here and in the public repository the packages are published from.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { memoryNonceStore, verifyToken, type Action, type TokenKeys } from '../src/index';

const CASES = 'bench/gate-tokens/cases.json';
type Case = { id: string; token: unknown; doing: Action; context: Record<string, unknown>; spends: number; expect: 'accept' | 'refuse' };

const raw = readFileSync(CASES);
const manifest = JSON.parse(readFileSync('bench/gate-tokens/manifest.json', 'utf8')) as { cases_sha256: string; cases: number };
const suite = JSON.parse(raw.toString('utf8')) as { keys: TokenKeys; cases: Case[] };

async function typescript(c: Case): Promise<string> {
  const cx = c.context;
  const store = memoryNonceStore();
  let res = 'accepted';
  for (let i = 0; i < c.spends; i++) {
    const r = await verifyToken(c.token as never, c.doing, {
      audience: cx.audience as string,
      keys: suite.keys,
      callerKey: cx.caller_key as string | undefined,
      onBehalfOf: cx.delegating_user as string | undefined,
      currentState: cx.current_state as Record<string, string | number> | undefined,
      nonceStore: store,
      now: new Date(cx.now as string),
    });
    res = r.ok ? 'accepted' : r.refusal;
  }
  return res;
}

describe('the frozen token suite', () => {
  it('is the file its manifest names', () => {
    expect(createHash('sha256').update(raw).digest('hex')).toBe(manifest.cases_sha256);
    expect(suite.cases).toHaveLength(manifest.cases);
  });

  it('TypeScript: every control is accepted and every attack refused', async () => {
    const wrong: string[] = [];
    for (const c of suite.cases) {
      const res = await typescript(c);
      if ((res === 'accepted' ? 'accept' : 'refuse') !== c.expect) wrong.push(`${c.id}: expected ${c.expect}, got ${res}`);
    }
    expect(wrong).toEqual([]);
  });

  it('Python gives the same answer, with the same refusal code, on every case', async () => {
    const py = JSON.parse(execFileSync('python3', ['-I', 'packages/gate-executor-py/tests/run_suite.py', CASES], { encoding: 'utf8', timeout: 300_000, maxBuffer: 1 << 26 })) as Record<string, string>;
    const differ: string[] = [];
    for (const c of suite.cases) {
      const ts = await typescript(c);
      if (py[c.id] !== ts) differ.push(`${c.id}: TypeScript ${ts}, Python ${py[c.id]}`);
    }
    expect(differ).toEqual([]);
    expect(Object.keys(py)).toHaveLength(suite.cases.length);
  }, 300_000);
});
