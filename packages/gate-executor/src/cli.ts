/**
 * The offline check of a v2 gate token, as a command (bundled to public/gate/verify-token-v2.mjs):
 *
 *   node verify-token-v2.mjs token.json --action action.json --audience <name>
 *        [--state state.json] [--on-behalf-of <user>] [--keys keys.json] [--at <ISO time>] [--json]
 *
 * The same check as @xyntherium/gate-executor's verifyToken(), which this file is built from. It cannot
 * check single use: spend the token with POST /v1/gate/verify-token, or keep your own nonce record.
 * Node 24+ (native Ed25519 and ML-DSA). Exit 0 when the token is good for the action, 1 when it is not, 2 when it could
 * not be checked: bad usage, or an input that could not be read (a folder, a missing or unreadable file, not JSON).
 */
import { readFileSync, statSync } from 'node:fs';
import { BUILT_IN_KEYS, keysFrom, verifyToken } from './index';

const USAGE = 'usage: node verify-token-v2.mjs token.json --action action.json --audience <name> [--state state.json] [--on-behalf-of <user>] [--keys keys.json] [--at <ISO time>] [--json]';
const VALUED = ['--action', '--audience', '--state', '--on-behalf-of', '--keys', '--at'];

/** The run cannot check what it was given: it says why, checks nothing and exits 2. Since 2026-12-20, never a silent pass. */
class Unread extends Error {}
const readProblem = (e: unknown) => {
  const code = (e as { code?: string } | null)?.code;
  return code === 'ENOENT' ? 'no such file' : code === 'EACCES' || code === 'EPERM' ? 'could not be read (permission denied)' : `could not be read (${code ?? 'error'})`;
};
function readJson(file: string, what: string): unknown {
  let text = '';
  let folder = false;
  try {
    folder = statSync(file).isDirectory();
    if (!folder) text = readFileSync(file, 'utf8');
  } catch (e) {
    throw new Unread(`${file}: ${readProblem(e)}`);
  }
  if (folder) throw new Unread(`${file}: a folder; give the ${what} file itself`);
  try {
    return JSON.parse(text);
  } catch {
    throw new Unread(`${file}: not JSON`);
  }
}

/** The flags and the one positional argument, or Unread for a flag with no value and anything this command does not take. */
function parseArgs(argv: readonly string[]): { tokenFile: string | undefined; flags: Map<string, string>; json: boolean } {
  const flags = new Map<string, string>();
  const rest: string[] = [];
  let json = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--json') json = true;
    else if (VALUED.includes(a)) {
      const v = argv[i + 1];
      if (v === undefined || v.startsWith('--')) throw new Unread(`${a} needs a value\n${USAGE}`);
      flags.set(a, v);
      i += 1;
    } else rest.push(a);
  }
  // One token at a time: anything else given is refused, never passed over.
  if (rest.length > 1) throw new Unread(`${rest.slice(1).join(' ')}: not an argument this command takes (one token at a time)\n${USAGE}`);
  return { tokenFile: rest[0], flags, json };
}

async function main(): Promise<number> {
  try {
    const { tokenFile, flags, json } = parseArgs(process.argv.slice(2));
    const arg = (name: string) => flags.get(name);
    const actionFile = arg('--action');
    const audience = arg('--audience');
    if (!tokenFile || tokenFile.startsWith('--') || !actionFile || !audience) {
      console.error(USAGE);
      return 2;
    }
    const keysFile = arg('--keys');
    const at = arg('--at');
    if (at !== undefined && !Number.isFinite(Date.parse(at))) throw new Unread(`--at ${at}: not a time`);
    const keys = keysFile ? keysFrom(readJson(keysFile, 'keys') as never) : BUILT_IN_KEYS;
    const stateFile = arg('--state');
    const token = readJson(tokenFile, 'token');
    const action = readJson(actionFile, 'action');
    const currentState = stateFile ? readJson(stateFile, 'state') : undefined;
    const r = await verifyToken(token as never, action as never, { audience, keys, currentState: currentState as never, onBehalfOf: arg('--on-behalf-of'), now: at ? new Date(at) : undefined });
    if (json) console.log(JSON.stringify(r.ok ? { valid: true, spent: false } : { valid: false, refusal: r.refusal, detail: r.detail }));
    else console.log(r.ok ? 'VALID for this action (not spent: spend it with POST /v1/gate/verify-token, or record its nonce)' : `REFUSED (${r.refusal}): ${r.detail}`);
    return r.ok ? 0 : 1;
  } catch (e) {
    if (!(e instanceof Unread)) throw e;
    console.error(`${e.message}. Nothing was checked.`);
    return 2;
  }
}

main().then((c) => process.exit(c));
