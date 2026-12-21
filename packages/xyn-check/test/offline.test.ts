/**
 * xyn-check's own checks that need no gate: it refuses anything but a test key and the test endpoint, it stops when an
 * answer is not test mode, its version is pinned and it has no dependencies, and its words keep to the public-text
 * rules. The run of every attack against the gate's test mode is in the source repository (tests/xyn-check).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { refusal, runAll, VERSION } from '../cli.mjs';
import { ATTACKS, NOT_TESTABLE } from '../attacks.mjs';

const BANNED = /\b(certified|guaranteed|safe|only|first|quantum-proof|guardrail|trustless)\b/i;

describe('xyn-check, offline', () => {
  it('refuses a live key, any key that is not a test key, and an endpoint that is not the test endpoint', () => {
    expect(refusal('xyn_live_abcdefghijklmnop', 'https://www.xyntherium.com/v1/gate/sandbox')).toMatch(/live key/);
    expect(refusal('sk-abcdefghijklmnop', 'https://www.xyntherium.com/v1/gate/sandbox')).toMatch(/not a test key/);
    expect(refusal(undefined, 'https://www.xyntherium.com/v1/gate/sandbox')).toMatch(/no key/);
    expect(refusal('xyn_test_abcdefghijklmnop', 'https://www.xyntherium.com/v1/gate')).toMatch(/test endpoint/);
    expect(refusal('xyn_test_abcdefghijklmnop', 'http://www.xyntherium.com/v1/gate/sandbox')).toMatch(/https/);
    expect(refusal('xyn_test_abcdefghijklmnop', 'https://www.xyntherium.com/v1/gate/sandbox')).toBeNull();
  });

  it('a test-mode answer is required: anything else stops the run', async () => {
    await expect(runAll({ post: async () => ({ status: 200, json: { decision: 'ALLOW', environment: 'production' } }), verifyReceipt: async () => ({ ok: true, output: '' }) })).rejects.toThrow(/not test mode/);
  });

  it('has a pinned version, no dependencies, and publishes with provenance', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    expect(pkg.version).toBe(VERSION);
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.dependencies ?? {}).toEqual({});
    expect(pkg.publishConfig).toEqual({ access: 'public', provenance: true });
  });

  it('each attack and each untestable rule is stated, in plain words that keep to the public-text rules', () => {
    for (const a of ATTACKS) {
      expect(a.rule, a.id).toBeTruthy();
      expect(a.tech, a.id).toBeTruthy();
      expect(`${a.rule} ${a.tech}`, a.id).not.toMatch(BANNED);
    }
    for (const n of NOT_TESTABLE) expect(`${n.rule} ${n.why}`).not.toMatch(BANNED);
    expect(NOT_TESTABLE.length).toBeGreaterThan(0);
  });
});
