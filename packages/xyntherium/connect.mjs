#!/usr/bin/env node
/**
 * `npx xyntherium init` (gate hardening round 3, phase E): connect the AI tools on this machine to Xyntherium,
 * and get a first signed receipt.
 *
 *   1. finds Claude Code, Cursor and VS Code;
 *   2. adds the Xyntherium MCP server to each (it asks first unless --yes; --dry-run writes nothing; an existing
 *      config file is backed up as <file>.bak and merged, never replaced);
 *   3. sign-in: each tool asks you to sign in to Xyntherium (OAuth) the first time it uses a tool. This command
 *      never sees, asks for or stores a key or a token;
 *   4. runs a first real check (account-free, POST https://www.xyntherium.com/v1/try/first-receipt): a refund
 *      checked against a contract's cap, decided in code when you run it, recorded, and its NEW receipt signed
 *      then (Ed25519 and ML-DSA-65). Saves it as ./xyntherium-first-receipt.json (not with --dry-run) and prints
 *      how long the whole thing took. --amount <cents> picks the refund (default 250000: over the 100000 cap).
 *
 * No dependencies. Node 18+.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';

const MCP_URL = 'https://xyntherium.com/mcp';
const FIRST_RECEIPT_URL = process.env.XYN_FIRST_RECEIPT_URL || 'https://www.xyntherium.com/v1/try/first-receipt';
const RECEIPT_FILE = 'xyntherium-first-receipt.json';
const LABEL = 'xyntherium';
const args = process.argv.slice(2);
const yes = args.includes('--yes');
const dry = args.includes('--dry-run');
const started = Date.now();
const home = process.env.HOME || homedir();

const onPath = (cmd) => {
  try {
    execFileSync(process.platform === 'win32' ? 'where' : 'which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

export function detect(cwd = process.cwd()) {
  const found = [];
  if (onPath('claude') || existsSync(join(home, '.claude.json')) || existsSync(join(home, '.claude'))) found.push({ id: 'claude-code', name: 'Claude Code' });
  if (existsSync(join(home, '.cursor'))) found.push({ id: 'cursor', name: 'Cursor', file: join(home, '.cursor', 'mcp.json') });
  if (onPath('code') || existsSync(join(cwd, '.vscode'))) found.push({ id: 'vscode', name: 'VS Code (this project)', file: join(cwd, '.vscode', 'mcp.json') });
  return found;
}

function mergeJson(file, key, entry) {
  let doc = {};
  if (existsSync(file)) {
    try {
      doc = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      throw new Error(`${file} is not valid JSON; left as it is.`);
    }
    if (!dry) copyFileSync(file, `${file}.bak`);
  }
  doc[key] = { ...(doc[key] || {}), [LABEL]: entry };
  if (!dry) {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
  }
}

export function configure(client) {
  if (client.id === 'claude-code') {
    if (dry) return 'would run: claude mcp add --transport http xyntherium https://xyntherium.com/mcp';
    if (!onPath('claude')) return 'Claude Code was found but its command is not on your PATH; run: claude mcp add --transport http xyntherium https://xyntherium.com/mcp';
    execFileSync('claude', ['mcp', 'add', '--transport', 'http', LABEL, MCP_URL], { stdio: 'ignore' });
    return 'added (claude mcp add)';
  }
  if (client.id === 'cursor') {
    mergeJson(client.file, 'mcpServers', { url: MCP_URL });
    return `${dry ? 'would add to' : 'added to'} ${client.file}`;
  }
  mergeJson(client.file, 'servers', { type: 'http', url: MCP_URL });
  return `${dry ? 'would add to' : 'added to'} ${client.file}`;
}

/** One real check, made now: its decision and its new signed receipt. */
export async function firstReceipt(amountCents) {
  const res = await fetch(FIRST_RECEIPT_URL, { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'xyntherium-init' }, body: JSON.stringify(amountCents === undefined ? {} : { amount_cents: amountCents }) });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data || !data.receipt) throw new Error(data?.error?.message || `HTTP ${res.status}`);
  return data;
}

export async function main() {
  console.log('Xyntherium: connect your AI tools, then a first signed receipt.\n');
  const clients = detect();
  if (!clients.length) console.log('No Claude Code, Cursor or VS Code found here. See https://www.xyntherium.com/docs/connect for every other setup.');
  for (const c of clients) {
    let go = yes || dry;
    if (!go) {
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      go = /^y(es)?$/i.test((await rl.question(`Add Xyntherium to ${c.name}? [y/N] `)).trim());
      rl.close();
    }
    if (!go) {
      console.log(`  ${c.name}: skipped`);
      continue;
    }
    try {
      console.log(`  ${c.name}: ${configure(c)}`);
    } catch (e) {
      console.log(`  ${c.name}: not changed (${e instanceof Error ? e.message : 'error'})`);
    }
  }
  if (clients.length) console.log('\nSign-in: the first time each tool uses Xyntherium, it opens a browser for you to sign in (OAuth). This command never handles a key or a token.\n');
  const i = args.indexOf('--amount');
  const amount = i >= 0 ? Number(args[i + 1]) : undefined;
  process.stdout.write('Running a first check (an agent asks to refund an order; a contract caps refunds)… ');
  try {
    const r = await firstReceipt(Number.isInteger(amount) ? amount : undefined);
    const seconds = ((Date.now() - started) / 1000).toFixed(1);
    console.log(`${r.decision}: ${r.summary}`);
    console.log(`Refund ${r.amount_cents} cents against a cap of ${r.cap_cents}. Decided and signed just now: receipt ${r.receipt_id}.`);
    if (!dry) {
      writeFileSync(RECEIPT_FILE, `${JSON.stringify(r.receipt, null, 2)}\n`);
      console.log(`Saved to ./${RECEIPT_FILE}. Check it yourself: node verify-receipt.mjs ${RECEIPT_FILE} (https://www.xyntherium.com/receipts/verify-receipt.mjs).`);
    }
    console.log(`Time to first receipt: ${seconds} s`);
    if (args.includes('--json')) console.log(JSON.stringify({ seconds: Number(seconds), decision: r.decision, receipt_id: r.receipt_id }));
  } catch (e) {
    console.log(`not run (${e instanceof Error ? e.message : 'error'}). Try again in a minute, or see https://www.xyntherium.com/docs/connect`);
    process.exitCode = 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
