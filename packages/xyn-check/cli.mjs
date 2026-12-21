#!/usr/bin/env node
/**
 * xyn-check: run a fixed list of attacks against the Xyntherium gate's TEST MODE and print PASS or FAIL for each.
 *
 *   npx xyn-check@0.1.0 --key xyn_test_…            (or XYN_TEST_KEY=xyn_test_… npx xyn-check@0.1.0)
 *   options: --endpoint <url>   the gate's test endpoint (default https://www.xyntherium.com/v1/gate/sandbox)
 *            --json             one JSON object instead of lines
 *
 * Test mode, always. It refuses any key that is not a test key (xyn_test_…), and stops if any answer is not labeled
 * "environment": "test". Nothing it sends can move money or touch a record: test decisions are synthetic and stored
 * nowhere. Receipts are checked offline with verify-receipt.mjs, the receipt verifier published at
 * https://www.xyntherium.com/receipts/verify-receipt.mjs, shipped in this package unchanged.
 *
 * Exit 0: every attack passed. 1: one or more failed. 2: bad usage, or a key that is not a test key.
 * Node 18.17 or later. No dependencies. No telemetry: it talks to the endpoint you give it and nothing else.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ATTACKS, NOT_TESTABLE } from './attacks.mjs';

export const VERSION = '0.1.0';
export const DEFAULT_ENDPOINT = 'https://www.xyntherium.com/v1/gate/sandbox';
const HERE = dirname(fileURLToPath(import.meta.url));

/** Why a key or endpoint is refused, or null. Pure (tests). */
export function refusal(key, endpoint) {
  if (!key) return 'no key: pass --key xyn_test_… or set XYN_TEST_KEY';
  if (!/^xyn_test_[A-Za-z0-9_-]{8,}$/.test(key)) return key.startsWith('xyn_live_') ? 'this is a live key: xyn-check runs in test mode, with a test key (xyn_test_…), and never with a live one' : 'not a test key: xyn-check takes a test key (xyn_test_…)';
  let u;
  try {
    u = new URL(endpoint);
  } catch {
    return `not a URL: ${endpoint}`;
  }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname))) return 'the endpoint must be https (or http on localhost)';
  if (!/\/v1\/gate\/sandbox\/?$/.test(u.pathname)) return 'the endpoint must be the gate\'s test endpoint, …/v1/gate/sandbox';
  return null;
}

/**
 * Check one receipt with the published verifier, as a user would: exit 0 means it verifies.
 * @param {string} scriptPath
 * @param {string | null} [keysFile]
 */
export function verifyWith(scriptPath, keysFile = null) {
  return async (receipt) => {
    const dir = mkdtempSync(join(tmpdir(), 'xyn-check-'));
    try {
      const file = join(dir, 'receipt.json');
      writeFileSync(file, JSON.stringify(receipt));
      try {
        execFileSync(process.execPath, [scriptPath, file, ...(keysFile ? ['--keys', keysFile] : [])], { stdio: 'pipe', encoding: 'utf8' });
        return { ok: true, output: '' };
      } catch (e) {
        return { ok: false, output: String(e.stdout ?? '').split('\n').filter((l) => /^\s+- /.test(l)).map((l) => l.trim().slice(2)).join('; ').slice(0, 300) };
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
}

/**
 * Run every attack. `post` sends one test-mode request and returns { status, json }; any 200 answer not labeled
 * test mode stops the run. Returns the results and the not-testable list.
 */
export async function runAll({ post, verifyReceipt }) {
  const guarded = async (body) => {
    const r = await post(body);
    if (r.status === 200 && r.json?.environment !== 'test') throw new Error('an answer was not labeled "environment": "test": stopped, this is not test mode');
    return r;
  };
  const ctx = { post: guarded, verifyReceipt, cache: {} };
  const results = [];
  for (const a of ATTACKS) {
    let out;
    try {
      out = await a.run(ctx);
    } catch (e) {
      if (/not test mode/.test(e.message)) throw e;
      out = { pass: false, detail: `error: ${e.message}` };
    }
    results.push({ id: a.id, rule: a.rule, tech: a.tech, pass: out.pass, detail: out.detail });
  }
  return { results, not_testable: NOT_TESTABLE };
}

async function main(argv) {
  const flag = (n) => {
    const i = argv.indexOf(`--${n}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log('xyn-check --key xyn_test_… [--endpoint https://www.xyntherium.com/v1/gate/sandbox] [--json]');
    return 0;
  }
  if (argv.includes('--version')) {
    console.log(VERSION);
    return 0;
  }
  const key = flag('key') ?? process.env.XYN_TEST_KEY;
  const endpoint = flag('endpoint') ?? DEFAULT_ENDPOINT;
  const no = refusal(key, endpoint);
  if (no) {
    console.error(`xyn-check: ${no}`);
    return 2;
  }
  const post = async (body) => {
    const res = await fetch(endpoint, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', 'user-agent': `xyn-check/${VERSION}` }, body: JSON.stringify(body) });
    return { status: res.status, json: await res.json().catch(() => null) };
  };
  const { results, not_testable } = await runAll({ post, verifyReceipt: verifyWith(join(HERE, 'verify-receipt.mjs')) });
  const passed = results.filter((r) => r.pass).length;
  if (argv.includes('--json')) console.log(JSON.stringify({ version: VERSION, endpoint, passed, total: results.length, results, not_testable }, null, 2));
  else {
    for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.id.padEnd(30)} ${r.detail}`);
    console.log(`\n${passed} of ${results.length} passed${passed === results.length ? '' : `; ${results.length - passed} failed`}.`);
    console.log(`Not testable from outside with a test key: ${not_testable.length} rules (xyn-check --json lists them, with why).`);
  }
  return passed === results.length ? 0 : 1;
}

const invoked = (() => {
  try {
    return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (invoked) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      console.error(`xyn-check: ${e.message}`);
      process.exit(1);
    },
  );
}
