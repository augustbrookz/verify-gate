#!/usr/bin/env node
/**
 * Check a Xyntherium receipt offline. Node 18 or later, no dependencies, no network.
 *
 *   node verify-receipt.mjs receipt.json|folder [more ...] [--key <public key>] [--keys keys.json] [--json]
 *        [--reference-id <your reference>] [--expect-verdict VERIFIED] [--at <ISO time>] [--account <account id>]
 *   node verify-receipt.mjs hash <file>              SHA-256 of a file's bytes
 *   node verify-receipt.mjs hash --text "some text"  SHA-256 of a text (UTF-8)
 *   node verify-receipt.mjs records-hash request.json  records_hash of the records in a request (or a bare array)
 *   node verify-receipt.mjs keygen [--out my.key]    a key pair of your own, for countersigning
 *   node verify-receipt.mjs countersign receipt.json --private-key-file my.key [--label "QA lead"] [--out file]
 *   node verify-receipt.mjs parts receipt.json --out <dir> [--keys keys.json]
 *                                                     the signed bytes, each signature and each public key as files,
 *                                                     to check with a tool that is not this script (OpenSSL 3.5+)
 *
 * What is checked, for every receipt given:
 *   1. the Ed25519 signature over the RFC 8785 (JCS) bytes of "receipt", under a key you trust
 *      (the keys published at https://www.xyntherium.com/docs/receipts are built in; --key and
 *      --keys replace them);
 *   1b. HYBRID (receipts made from 2026-12-07 on): when the receipt names a second signature inside its
 *      signed bytes ("signed_with": { ..., "also": [{ "alg": "ML-DSA-65", "key_id": ... }] }), that
 *      ML-DSA signature (FIPS 204) over the same bytes, under the key published for that key id. BOTH
 *      must verify, never either: a hybrid receipt whose ML-DSA signature is missing, wrong, or by a key
 *      not on your list FAILS. ML-DSA verification is implemented in this file (no dependency), and
 *      cross-checked against Node's own when Node has it (24.7+). A receipt that names no second
 *      signature is reported as "classical-only"; one made after hybrid signing began fails;
 *   2. payload_hash = sha256(JCS(payload));
 *   3. entry_hash = sha256((prev_hash or "GENESIS") + "|" + payload_hash + "|" + seq + "|" + request_id);
 *   2-3, HASH VERSION 2 (entries whose ledger says "hash_v": 2): the same two hashes
 *      with a domain tag in front: payload_hash = sha256("xyntherium/ledger/payload/v2\n" + JCS(payload));
 *      entry_hash = sha256("xyntherium/ledger/entry/v2\n" + (prev_hash or "GENESIS") + "|" + ...). A ledger
 *      with no "hash_v" is version 1. Any other value FAILS;
 *   4. the same two hashes for every later entry listed under "related";
 *   5. when several receipts of one chain are given: each entry's prev_hash is the entry_hash of the
 *      one before it;
 *   6. any countersignatures;
 *   Five entries written on 2026-12-16 fail check 2 for a known reason, stated in a signed erratum. They are shown as
 *   KNOWN DEFECT with the erratum's id; they still fail, and the exit code is still 1;
 *   7. the binding (added 2026-12-02): when the signed payload carries expires_at, that it has not passed
 *      (as of now, or --at); with --reference-id, that payload.reference_id is exactly that reference; with
 *      --expect-verdict, that the verdict is exactly that one. A receipt from before 2026-12-02 has neither
 *      field, and checks out as before unless you ask for a reference;
 *   8. VERSION 2 ("xyntherium.receipt/2", entries written from 2026-12-16 on that say more): the status of each key when it
 *      signed; for an approval or a refusal, the approver's passkey again, and, with --account, that both their keys signed
 *      these words; for a spend, that every check made at the spend passed; for a payment, its outcome, the payee check and
 *      the exchange rates against their hash; for a checkpoint, the outside authority's time stamp (RFC 3161) up to a root
 *      built in here. What was found is printed under the receipt. A version 1 receipt checks out as it always did.
 *   9. VERSION 3 ("xyntherium.receipt/3", every hybrid receipt signed from 2026-12-20 on): its signature suite, named inside
 *      the signed bytes. The suite must be one this script knows and accepts, the signatures the receipt names must be
 *      exactly the suite's, and every one of them must be there and verify under a published key registered for that
 *      algorithm. One valid signature is never enough. It also says everything version 2 says. Versions 1 and 2 check out
 *      as they always did, under their own rules.
 *
 * A receipt proves what was checked and what the engine answered, and that the record was not
 * changed afterwards. It does not prove the world matches.
 *
 * What is read: every file named, and every file in a folder named and in its subfolders (links followed). Nothing is
 * skipped: each file must hold at least one receipt, and every item in it must be one. A file that cannot be read, is
 * not JSON, holds no receipt or holds something else, a folder with no files, and a folder reached twice (a link loop)
 * stop the run before anything is checked, with exit code 2. Since 2026-12-20: before that, a list item that was not
 * an object was passed over.
 *
 * How a file is read (2026-12-23), the same here and in verify_receipt.py: UTF-8, a byte order mark allowed. A file that gives one
 * name twice in one object is refused: this script would read the last one and another reader the first, so the file would say two
 * things. So is JSON nested past 200. A number is its value, however it is written (1, 1.0 and 1e0 are one number). Signatures and
 * keys are base64url or base64 and nothing else, times are ISO 8601 with a zone, and an Ed25519 key or signature that holds a point
 * of small order, or a point written another way than its one way, is refused: under such a key one signature fits every receipt.
 * No receipt we issued is read differently.
 *
 * Exit code 0: at least one receipt was checked and everything given checks out. 1: something does not. 2: bad usage,
 * an input that could not be read as receipts, or nothing to check.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify, X509Certificate } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * The algorithm of a receipt's first signature. An appended signature in an algorithm this script does
 * not implement is reported as not understood — never as a pass, and never as a failure of the receipt.
 */
const ALGORITHMS = ['Ed25519'];
/**
 * The post-quantum algorithms a receipt may ALSO be signed with (hybrid signing, 2026-12-07). A receipt
 * that names one inside its signed bytes is valid only if that signature is there and verifies.
 */
const PQ_ALGORITHMS = ['ML-DSA-65'];
/**
 * SIGNATURE SUITES (version 3, 2026-12-20). A version 3 receipt names its suite inside its signed bytes
 * ("signed_with": { "suite": ... }), and the suite says which signatures it must carry: every one of them, in this
 * order, each under a published key registered for that algorithm. One missing is a failure. So is a suite this script
 * does not know, and one it knows and does not accept: ACCEPTED_SUITES is this script's policy, and --accept-suite adds
 * to it. ML-DSA-87 is known here and not accepted: it is built, and nothing signs with it yet.
 */
const SUITES = {
  'xyn-hybrid-ed25519-mldsa65/1': ['Ed25519', 'ML-DSA-65'],
  'xyn-hybrid-ed25519-mldsa87/1': ['Ed25519', 'ML-DSA-87'],
};
const ACCEPTED_SUITES = ['xyn-hybrid-ed25519-mldsa65/1'];
/** The post-quantum algorithms a suite may name. Versions 1 and 2 name ML-DSA-65 alone (PQ_ALGORITHMS). */
const SUITE_PQ_ALGORITHMS = ['ML-DSA-65', 'ML-DSA-87'];
/** What is wrong with the suite a receipt names, given the algorithms it names inside its signed bytes; or null. */
export function suiteProblem(suite, named, accepted = ACCEPTED_SUITES) {
  if (typeof suite !== 'string' || !suite) return 'it names no signature suite';
  const want = Object.prototype.hasOwnProperty.call(SUITES, suite) ? SUITES[suite] : null;
  if (!want) return `its signature suite "${suite.slice(0, 80)}" is not one this verifier knows`;
  if (!accepted.includes(suite)) return `its signature suite ${suite} is not one this verifier accepts (it accepts ${accepted.join(', ') || 'none'})`;
  if (named.length !== want.length || want.some((a, i) => named[i] !== a)) return `suite ${suite} requires ${want.join(' and ')}, and it names ${named.map((a) => String(a)).join(' and ') || 'nothing'}`;
  return null;
}
/** What a receipt is read as when it does not say: every receipt issued before 2026-12-06. */
const DEFAULT_ALG = 'Ed25519';

/**
 * The published keys, with the day each began signing (since) and, for a retired key, the day it stopped (until).
 * hybrid_from: a record made from that instant on must carry the ML-DSA signature too, or it fails.
 * dated: the key says which day it signed (signed_with.on) when the record is older than the key.
 * A receipt names the key that signed it and this script RESOLVES THAT ID here — it does not try each
 * key until one works, and it is not one key compiled in. The current list is also served at
 * https://www.xyntherium.com/v1/receipts/keys, and every key we sign with at https://www.xyntherium.com/v1/keys;
 * --keys takes either and replaces this one with it.
 */
// keys:receipt/Ed25519 (written by scripts/keys-sync.mjs)
const TRUSTED_KEYS = [
  { key_id: '904d3e7fe806f62f', public_key: 'AzgJITvhzUUxB6B-weQB9TD4GOpzDDBLPXqmsgSHMVQ', status: 'active', since: '2026-11-30', hybrid_from: '2026-12-08T00:00:00.000Z' },
];
// end keys

/**
 * The published ML-DSA keys (https://www.xyntherium.com/v1/receipts/keys, "pq_keys"). Raw public keys,
 * base64url. A hybrid receipt carries no ML-DSA public key: its signature is checked under the key
 * published here for the key id it names. --keys replaces this list with the one in the file.
 */
// keys:receipt/ML-DSA-65 (written by scripts/keys-sync.mjs)
const TRUSTED_PQ_KEYS = [
  { key_id: '217ff79439547424', alg: 'ML-DSA-65', public_key: 'UIc9aIJDUwdaTal_V4s73hmDRrtxlPDARFlZEWjAMju1lGA9rR09m8lyDndb_s-D2FMxFmlfFTPwdDL_xPEtVZl3-MiHk3v52g2Ig3PCgLldV8Icia4iogz8xTBUzx6UvCxOdPfR5UDYC_08e70J51HfRQ1xt1Q2nKJCFi2HK6ArJK680cY67L2hSNPmhSk9aGTDXdVc-YoIJBkM7F831dUun6t7LvJEqf24jfPPc0kxeIjxcxGBnCRpB12lUzHNUPKfVOzFOYntoFwK5dCUErklopCEJ5ZKP81CchN0JogzBMlgGMX1PBOR_lf2serElRUlw44LT7Q083nOjH5I__mB7mTfgikePOEKJOmIe8RNPUZZk583qvdJMFHcSIdhgqJ5nuGU6TK2562x7oa7QKSFsjKOhBPufO_h7S3HT2-iQtz0IXAWr5DXKUoteptF-DvrGxE0wtSejbCXqO2uR-BF9Y2Sgv7gWgRAbYgkPpFnHEcSSdG_b01IoudC_jdmQ9DY8I2hKPrTVkfGjvRU7RTVW_HjJSN6O38wBxioKP7W2CEVP0cs5qYQ0bMaAyaR75-zM-WQ-y8JWMlco2td91HcMEs-AdmzThJ_m0-I2d8MrTskqgL7T--0L8476xa-Q7j3c3MGHxxJEWXgYf-Z045aFucM8zig5U3tkIwd4Wdx-cW7XmMphTS58KkJT2J9K9ZYZX0ohgKGSrzqAy_qiRF14tCVqUM_1NZMUkU40iE7utYDa-ds8_yomKi8Kiq4zo7We7WqkxLylCRlGvtJFR-TrYjJKNXE8zFLwJAtTNP0R6W93NRO3cfcQcWrTBGvy7d6rupQJscRlVzp3qQyo_OXjlL5tiLEkLRu_9B3fG49VZmyaes11a5gpMNPtMMoPYKUV9QoUwC3rSq2A91iHqTlPKi5uTNau_Z1-zm4H1wCB8mVeuNK12PxsCiVWd6IghI25wjBLYEGAKep2t15SboCUW2AwvYhudcjuodASKMgCh_abjheo-ba6AA2TMe5TrqRXCU-3L-zg3qcJqWh3CaiMIVqLMBvccroIqbMLvMs0trHY9cOCSjOkQV0i96GC3FVz9euC2uAh_8ICqIoX49v0GzNGXmrxS5RUBH0JOWoh-7KOtfXpyablGV9EPNEt4s-sHZlpLCO5JTdLLqiW1XirQ7V6idtruyn_LbM49WF5MeCdwGW6x0u3ye7v36as-ffQpSIoTwi63uRg0tivnL7L9vdTNkAdRXrbEjrrfJX-7YtrB7oUZzdgQUcWXq0ltjvX8Ix32Qsph-IZELWhjhiORQP049qvwGvhFBdG2l2dDZit_8ZgUxT-XVn6t92T50WU5Sh1rocUHs9O_XXFtfur4VHIzCvchuvWJHX9eZP6PoqLF6p7q5NDKpd8HaWhlf9oEI11DcCSWTjdgSvnrwUjs20oMJWYg8TtV2W9-ihKPuAMJ-GO1GhxALwAvBF7ThUaxv88jwZ5Gy8DcdnjoS0uB-lWGMiu2ck25kg_A6SVmeTVKaOOTXeySBUQ_K2NIoo1iilKgXJlhvepJdm1qBMbd-VVnyGjBdLUF_9sbmWGevmxSKpWvrQLwzaEopDOkf7_28pakRPriQLbpgUTPmN-lai8DuRrBJ68y1ZTfUn10aDkrKnQgmeCI4x06HSmZIDvuusogW-7Gw01lDlNWAHcXoQnFpzfJPaLRPj_mxHTeN53sp_xYnGOZn0JAcO7FmU3QU1hQcG6_fGEutFy9dTMHVQt9XaPYSs9cOLYT9dgnD4jYWqUYmCj3e03QWjKquFfzSZavaCX2fbvqoRlw3SU0_CL9NdfyNfAuVUZttOiWuFJP0CQJKjPyuxpxfLwlRjsGhkfDn2fq2_3X_kmmVT6Qq2yf3oQTHE2aftm3mLJlEddMPLNDoV_lPcGEc43hybevDNa1_CT-Y_-OfqYH77VZY6KNa5cMuXrPYW5n0flYhvLByiCQ1SMlv8h_ewsqVGvBP7RzEu7gQbhkw0b7gzb6cePAGbhEoUAEZp_mtusUCmVeI-7XRTUc3ythgCJVpVvUkPBhLmXCHXBEgFhQFO6MOzl9ISP-4sTXLJC32isOorHmzE1WHZ2pJ56lne9t_KYbMl06pbJ9HdoEX-PvYHuVvd7vZJhgL32KkNcysPYzWyxMe6SBzdCacEKNSS6ecjIqBd_N5UFwxOyMFxap3F6uQquv-b7b8wg33uyrXg1l6o-62O3hUhLogfIIJEPrx48yHPgGSK_Y3GcXHpubadX59meQxVlUZBCMS8g-0UIH-Tq64ljN77Ix-Xpd5TgJKGpcYmyisWLAdLQlO8ea24-HfyMvltF7L35lARtBZNgWK8uYPnAeovf7MiNu4yuA3oKBHen6cXog9lyOajgYmkydTvrjFb3L6qOlD8ObQ4sPIe0JMnevW9fJL-StcSvbwnCZiynrW-BFgL1J1nFTskVMX8QDM3E3Lgrl5YUByTVCdGjOPI2r4brKEtzFn0P-T1G9aXyV2AfasaeP-faPyaod9gDfHpQ27MdlBWfHR3z7VhDXlfLVwJZAGeFtWPjq6pcPnHkFOyxP1GbyWDyDTn5USWdZLnOPY5sahjsTA', status: 'active', since: '2026-12-07' },
];
// end keys

/** The two lists in a keys file: the key registry (/v1/keys) or the receipt keys alone (/v1/receipts/keys). */
function keyLists(doc) {
  if (doc?.schema !== 'xyntherium.keys/1') return { keys: doc?.keys ?? [], pq_keys: doc?.pq_keys ?? [] };
  const of = (alg) =>
    doc.keys
      .filter((k) => k.use === 'receipt' && k.alg === alg)
      .map(({ valid_from, valid_to, ...k }) => ({ ...k, status: k.status ?? (valid_to ? 'retired' : 'active'), since: valid_from, ...(valid_to ? { until: valid_to } : {}) }));
  return { keys: of('Ed25519'), pq_keys: [...of('ML-DSA-65'), ...of('ML-DSA-87')] };
}

/** The day of the newest record in a receipt: the result's own, or that of an entry about it. */
const newestDay = (r) => [r.issued_at, ...(Array.isArray(r.related) ? r.related.map((x) => x?.recorded_at) : [])].reduce((max, x) => (typeof x === 'string' && x.slice(0, 10) > max ? x.slice(0, 10) : max), '');
const isDay = (x) => typeof x === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(x);
/** The day a receipt says it was signed, and the days of the keys that signed it. Every problem, in words. */
function signingDayProblems(r, keys) {
  const made = newestDay(r);
  const on = r.signed_with?.on;
  const out = [];
  if (on !== undefined && !isDay(on)) out.push('signed_with.on is not a day (YYYY-MM-DD)');
  else if (on !== undefined && on < made) out.push(`this receipt says it was signed on ${on}, before its record was made (${made})`);
  for (const k of keys) {
    const since = k.since ?? '';
    if (k.until && made > k.until) out.push(`key ${k.key_id} stopped signing on ${k.until}, and this record is from ${made}: that key cannot have signed it`);
    if (on === undefined) {
      if (k.dated && made < since) out.push(`key ${k.key_id} began signing on ${since}, this record is from ${made || 'an unknown day'}, and the receipt does not say which day it was signed`);
    } else if (isDay(on)) {
      if (on < since) out.push(`key ${k.key_id} began signing on ${since}, and this receipt says it was signed on ${on}`);
      if (k.until && on > k.until) out.push(`key ${k.key_id} stopped signing on ${k.until}, and this receipt says it was signed on ${on}`);
    }
  }
  return out;
}

const SCHEMA = 'xyntherium.receipt/1';
/** An entry that says more than it used to (2026-12-16 on). Every other entry's receipt is still version 1. */
const SCHEMA_V2 = 'xyntherium.receipt/2';
/** Every hybrid receipt signed from 2026-12-20 on: it names its signature suite, and says what version 2 said. */
const SCHEMA_V3 = 'xyntherium.receipt/3';
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const b64url = (buf) => Buffer.from(buf).toString('base64url');

/** A file is not what it says it is, or says two things. Its message is shown as it is. */
class Unreadable extends Error {}

/** A file's bytes as text: UTF-8, where a byte that is not is an error and never a replacement character. A byte order mark is dropped. */
function textOf(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Unreadable('not text (UTF-8)');
  }
}

const MAX_DEPTH = 200;
/**
 * JSON, read the one way. JSON.parse keeps the last of two equal names and says nothing, and another reader keeps the first: a name
 * given twice in one object is refused, and so is nesting past MAX_DEPTH. JSON.parse has checked the grammar by the time the text is
 * walked, so the walk only has to find strings, brackets and colons.
 */
export function readJson(text) {
  const value = JSON.parse(text);
  const open = [];
  let last = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      const from = i;
      for (i++; text[i] !== '"'; i++) if (text[i] === '\\') i++;
      last = text.slice(from, i + 1);
    } else if (c === '{' || c === '[') {
      if (open.push(c === '{' ? new Set() : null) > MAX_DEPTH) throw new Unreadable(`nested more than ${MAX_DEPTH} deep`);
    } else if (c === '}' || c === ']') open.pop();
    else if (c === ':') {
      const name = JSON.parse(last);
      const names = open[open.length - 1];
      if (names.has(name)) throw new Unreadable(`the name ${last.slice(0, 80)} is given twice in one object, so what it says depends on who reads it`);
      names.add(name);
    }
  }
  return value;
}

/** Base64url or base64, padded or not, and nothing else. Buffer.from passes over what it cannot read, so many texts would be one signature. */
function fromBase64(s) {
  const m = typeof s === 'string' ? /^([A-Za-z0-9+/_-]*)={0,2}$/.exec(s) : null;
  if (!m || m[1].length % 4 === 1) throw new Error('not base64');
  return Buffer.from(m[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function fromText(s) {
  const t = String(s).trim();
  if (/^[0-9a-f]{64}$/i.test(t)) return Buffer.from(t, 'hex');
  return fromBase64(t);
}

/** An ISO 8601 time with a zone, as epoch milliseconds (a finer fraction is cut); null for anything else, a day that does not exist included. */
function timeOf(s) {
  const m = typeof s === 'string' ? /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?(?:Z|([+-])(\d\d):(\d\d))$/.exec(s) : null;
  if (!m) return null;
  const [year, month, day, hour, minute, second, , , zoneHour, zoneMinute] = m.slice(1).map((x) => Number(x ?? 0));
  if (year < 1 || hour > 23 || minute > 59 || second > 59 || zoneHour > 23 || zoneMinute > 59) return null;
  const at = new Date(0);
  at.setUTCFullYear(year, month - 1, day);
  if (at.getUTCMonth() !== month - 1 || at.getUTCDate() !== day) return null;
  at.setUTCHours(hour, minute, second, Number((m[7] ?? '').padEnd(3, '0').slice(0, 3)));
  return at.getTime() - (m[8] === '-' ? -1 : 1) * (zoneHour * 60 + zoneMinute) * 60_000;
}

/** The raw 32 bytes of a public key given as base64url, base64, hex or an SPKI PEM. */
function publicRaw(key) {
  const pem = /-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/.exec(String(key));
  const der = pem ? fromBase64(pem[1].replace(/\s+/g, '')) : null;
  if (der && !der.subarray(0, 12).equals(SPKI)) throw new Error('not an Ed25519 public key');
  const raw = der ? der.subarray(12) : fromText(key);
  if (raw.length !== 32) throw new Error('an Ed25519 public key is 32 bytes');
  return raw;
}

/** The 32-byte seed of a private key given as base64url, base64, hex or a PKCS#8 PEM. */
function privateSeed(key) {
  const pem = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/.exec(String(key));
  const raw = pem ? Buffer.from(pem[1].replace(/\s+/g, ''), 'base64').subarray(16) : fromText(key);
  if (raw.length !== 32) throw new Error('an Ed25519 private key is a 32-byte seed');
  return raw;
}

const keyIdOf = (raw) => sha256(raw).slice(0, 16);

/** A string or a name as RFC 8785 writes it. Half of a surrogate pair has no UTF-8, so there are no bytes to sign. */
function jcsText(v) {
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(v)) throw new Error('a string holds a lone surrogate');
  return JSON.stringify(v);
}

/** RFC 8785 canonical JSON. Receipts hold whole numbers only. */
function jcs(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('a receipt never holds a number that is not a whole number');
    return String(v);
  }
  if (typeof v === 'string') return jcsText(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  if (typeof v === 'object') {
    return `{${Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((k) => `${jcsText(k)}:${jcs(v[k])}`)
      .join(',')}}`;
  }
  throw new Error(`cannot canonicalize a ${typeof v}`);
}

/**
 * records_hash, scheme jcs-sha256/1 (https://www.xyntherium.com/docs/receipts#records-hash): the records in the
 * order sent, each with only the keys sent among label, text, json, source_url, timestamp (label and timestamp
 * trimmed), as RFC 8785 bytes (numbers in ECMAScript's shortest form), then SHA-256, lowercase hex.
 */
export function recordsHash(records) {
  if (!Array.isArray(records)) throw new Error('records must be an array');
  // What the service takes: it refuses these too, so such records have no records_hash to compare with.
  for (const r of records) {
    if (!r || typeof r.label !== 'string') throw new Error('a record needs a label, as text');
    if (r.text === undefined && r.json === undefined) throw new Error('a record needs text or json');
    if (r.timestamp !== undefined && typeof r.timestamp !== 'string') throw new Error('a timestamp is text');
  }
  const canon = records.map((r) => ({
    label: r.label.trim(),
    ...(r.text !== undefined ? { text: r.text } : { json: r.json }),
    ...(r.source_url !== undefined ? { source_url: r.source_url } : {}),
    ...(r.timestamp !== undefined ? { timestamp: r.timestamp.trim() } : {}),
  }));
  const any = (v) => {
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new Error('a record holds a number that is not finite');
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return `[${v.map(any).join(',')}]`;
    if (v && typeof v === 'object') return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map((k) => `${jcsText(k)}:${any(v[k])}`).join(',')}}`;
    return jcs(v);
  };
  return sha256(Buffer.from(any(canon), 'utf8'));
}

// --- ML-DSA (FIPS 204) signature verification, in plain JavaScript: node:crypto's SHAKE only. ---
const Q = 8380417;
const D = 13;
// name: [k, l, bits of gamma1, gamma2, tau, bytes of c~, omega, eta]
const MLDSA = {
  'ML-DSA-44': [4, 4, 17, (Q - 1) / 88, 39, 32, 80, 2],
  'ML-DSA-65': [6, 5, 19, (Q - 1) / 32, 49, 48, 55, 4],
  'ML-DSA-87': [8, 7, 19, (Q - 1) / 32, 60, 64, 75, 2],
};
const mod = (a) => ((a % Q) + Q) % Q;
/** a * b mod q. Both are below 2^23, so the product is below 2^46 and a double holds it exactly. */
const mul = (a, b) => (a * b) % Q;
const ZETAS = (() => {
  const out = [];
  for (let i = 0; i < 256; i++) {
    let e = 0;
    for (let b = 0; b < 8; b++) e |= ((i >> b) & 1) << (7 - b);
    let z = 1;
    for (let n = 0; n < e; n++) z = mul(z, 1753);
    out.push(z);
  }
  return out;
})();
const shake = (name, data, n) => createHash(name, { outputLength: n }).update(data).digest();

function ntt(input) {
  const w = input.slice();
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1)
    for (let start = 0; start < 256; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = mul(z, w[j + len]);
        w[j + len] = mod(w[j] - t);
        w[j] = mod(w[j] + t);
      }
    }
  return w;
}

function intt(input) {
  const w = input.slice();
  let m = 256;
  for (let len = 1; len < 256; len <<= 1)
    for (let start = 0; start < 256; start += 2 * len) {
      const z = Q - ZETAS[--m];
      for (let j = start; j < start + len; j++) {
        const t = w[j];
        w[j] = mod(t + w[j + len]);
        w[j + len] = mul(z, mod(t - w[j + len]));
      }
    }
  return w.map((x) => mul(8347681, x));
}

/** 256 little-endian fields of `bits` bits each. */
function unpack(data, bits) {
  const out = new Array(256);
  let acc = 0;
  let have = 0;
  let pos = 0;
  for (let i = 0; i < 256; i++) {
    while (have < bits) {
      acc += data[pos++] * 2 ** have;
      have += 8;
    }
    out[i] = acc % 2 ** bits;
    acc = Math.floor(acc / 2 ** bits);
    have -= bits;
  }
  return out;
}

/** A polynomial of the public matrix, already in NTT form (FIPS 204, Algorithm 30). */
function rejNttPoly(seed) {
  for (let n = 840; ; n *= 2) {
    const s = shake('shake128', seed, n);
    const out = [];
    for (let i = 0; i + 2 < s.length; i += 3) {
      const z = ((s[i + 2] & 127) << 16) | (s[i + 1] << 8) | s[i];
      if (z < Q && out.push(z) === 256) return out;
    }
  }
}

/** The challenge polynomial: tau coefficients of +1 or -1, the rest 0 (Algorithm 29). */
function sampleInBall(cTilde, tau) {
  for (let n = 8 + 256; ; n *= 2) {
    const s = shake('shake256', cTilde, n);
    const c = new Array(256).fill(0);
    let pos = 8;
    let ok = true;
    for (let i = 256 - tau; i < 256 && ok; i++) {
      let j;
      do {
        if (pos >= s.length) {
          ok = false;
          break;
        }
        j = s[pos++];
      } while (j > i);
      if (!ok) break;
      const bit = i + tau - 256;
      c[i] = c[j];
      c[j] = (s[bit >> 3] >> (bit & 7)) & 1 ? Q - 1 : 1;
    }
    if (ok) return c;
  }
}

/** The hint, or null when it is not encoded the one way allowed (Algorithm 21). */
function hints(y, k, omega) {
  const h = Array.from({ length: k }, () => new Uint8Array(256));
  let index = 0;
  for (let i = 0; i < k; i++) {
    if (y[omega + i] < index || y[omega + i] > omega) return null;
    const first = index;
    while (index < y[omega + i]) {
      if (index > first && y[index - 1] >= y[index]) return null;
      h[i][y[index]] = 1;
      index++;
    }
  }
  for (let i = index; i < omega; i++) if (y[i] !== 0) return null;
  return h;
}

/** FIPS 204's UseHint (Algorithm 40): the high bits of r, corrected by the hint. */
function applyHint(h, r, gamma2) {
  const m = (Q - 1) / (2 * gamma2);
  let r0 = r % (2 * gamma2);
  if (r0 > gamma2) r0 -= 2 * gamma2;
  let r1;
  if (r - r0 === Q - 1) {
    r1 = 0;
    r0 -= 1;
  } else r1 = (r - r0) / (2 * gamma2);
  if (!h) return r1;
  return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
}

/**
 * True when `signature` is a valid ML-DSA signature of `message` under `publicKey` (FIPS 204, Algorithms 3
 * and 8). Verification uses public data only. `iface` is 'external' for ordinary use; 'internal' (the message
 * is the already formatted M') and 'mu' (the 64-byte message representative) exist to run NIST's test vectors.
 */
export function mldsaVerify(alg, publicKey, message, signature, context = Buffer.alloc(0), iface = 'external') {
  const p = MLDSA[alg];
  if (!p) return false;
  const [k, l, g1bits, gamma2, tau, clen, omega, eta] = p;
  const gamma1 = 2 ** g1bits;
  const zbytes = 32 * (g1bits + 1);
  if (publicKey.length !== 32 + 320 * k || signature.length !== clen + l * zbytes + omega + k || context.length > 255) return false;
  const rho = publicKey.subarray(0, 32);
  const cTilde = signature.subarray(0, clen);
  const z = [];
  for (let i = 0; i < l; i++) z.push(unpack(signature.subarray(clen + zbytes * i, clen + zbytes * (i + 1)), g1bits + 1).map((v) => gamma1 - v));
  const h = hints(signature.subarray(clen + l * zbytes), k, omega);
  if (!h) return false;
  for (const poly of z) for (const v of poly) if (Math.abs(v) >= gamma1 - tau * eta) return false;
  const mu =
    iface === 'mu'
      ? message
      : shake('shake256', Buffer.concat([shake('shake256', publicKey, 64), iface === 'internal' ? message : Buffer.concat([Buffer.from([0, context.length]), context, message])]), 64);
  const cHat = ntt(sampleInBall(cTilde, tau));
  const zHat = z.map((poly) => ntt(poly.map(mod)));
  const w1bits = gamma2 === (Q - 1) / 88 ? 6 : 4;
  const w1 = Buffer.alloc(32 * w1bits * k);
  for (let i = 0; i < k; i++) {
    const acc = new Array(256).fill(0);
    for (let j = 0; j < l; j++) {
      const a = rejNttPoly(Buffer.concat([rho, Buffer.from([j, i])]));
      for (let n = 0; n < 256; n++) acc[n] = (acc[n] + mul(a[n], zHat[j][n])) % Q;
    }
    const tHat = ntt(unpack(publicKey.subarray(32 + 320 * i, 32 + 320 * (i + 1)), 10).map((v) => (v * 2 ** D) % Q));
    const w = intt(acc.map((v, n) => mod(v - mul(cHat[n], tHat[n]))));
    for (let n = 0; n < 256; n++) {
      const v = applyHint(h[i][n], w[n], gamma2);
      const bit = w1bits * (256 * i + n);
      w1[bit >> 3] |= (v << (bit & 7)) & 255;
      if ((bit & 7) + w1bits > 8) w1[(bit >> 3) + 1] |= v >> (8 - (bit & 7));
    }
  }
  return shake('shake256', Buffer.concat([mu, w1]), clen).equals(cTilde);
}

/** DER around a raw ML-DSA-65 public key (SubjectPublicKeyInfo, OID 2.16.840.1.101.3.4.3.18). */
const MLDSA65_SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');

/** Node's own ML-DSA-65 (OpenSSL 3.5, Node 24.7 or later): true or false, or null when this Node has none. */
function nativeMldsa65Verify(publicKey, message, signature) {
  let key;
  try {
    key = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI, publicKey]), format: 'der', type: 'spki' });
  } catch {
    return null;
  }
  try {
    return edVerify(null, message, key, signature);
  } catch {
    return null;
  }
}

/**
 * Is `value` (base64url) a valid signature of `message` in `alg` under the raw public key? Checked by the
 * implementation in this file and, where Node has its own, by that as well: if the two ever disagree the
 * answer is false. Returns { ok, checks } where checks says how many implementations agreed.
 */
function pqSignatureValid(alg, message, value, publicKey) {
  let sig;
  try {
    sig = fromBase64(value);
  } catch {
    return { ok: false, checks: 0 };
  }
  const bytes = Buffer.from(message, 'utf8');
  const mine = mldsaVerify(alg, publicKey, bytes, sig);
  const native = alg === 'ML-DSA-65' ? nativeMldsa65Verify(publicKey, bytes, sig) : null;
  if (native === null) return { ok: mine, checks: 1 };
  return { ok: mine && native, checks: 2, disagree: mine !== native };
}

/** The points of small order on Ed25519, as they are written, without the sign bit: orders 4, 1, 8, 8 and 2. */
const SMALL_ORDER = ['0000000000000000000000000000000000000000000000000000000000000000', '0100000000000000000000000000000000000000000000000000000000000000', '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'];
/** Is this a point written its one way (y below 2^255 - 19), and not one of small order? Node 24 refuses such a key itself; 18, 20 and 22 do not. */
export function soundPoint(raw) {
  const y = Buffer.from(raw);
  y[31] &= 0x7f;
  return !SMALL_ORDER.includes(y.toString('hex')) && !(y[31] === 0x7f && y[0] >= 0xed && y.subarray(1, 31).every((b) => b === 0xff));
}

/** Ed25519 over these bytes (https://www.xyntherium.com/docs/receipts): S below the group order, and a sound key and R. */
function ed25519Valid(raw, bytes, sig) {
  if (raw.length !== 32 || sig.length !== 64 || !soundPoint(raw) || !soundPoint(sig.subarray(0, 32))) return false;
  return edVerify(null, bytes, createPublicKey({ key: Buffer.concat([SPKI, raw]), format: 'der', type: 'spki' }), sig);
}

function signatureValid(message, signature, publicKey) {
  try {
    return ed25519Valid(publicRaw(publicKey), Buffer.from(message, 'utf8'), fromBase64(signature));
  } catch {
    return false;
  }
}

/**
 * Entries Xyntherium wrote with a fault, each stated in a signed erratum (https://www.xyntherium.com/docs/receipts#errata).
 * Entries are never changed, so these go on failing: their hash does NOT verify, and this script says so. It names the
 * cause only for the exact entry: the entry_hash, the recorded payload_hash and the hash computed here from the contents
 * must all be the listed ones. A changed copy of one is an ordinary failure.
 */
const KNOWN_DEFECTS = [
  {
    erratum: 'xyn-erratum-2026-12-16-1',
    cause: 'fields out of canonical order in xyn_payment_record before 20261218100000',
    entries: [
      { entry_hash: '4206cd6034a518a87a251a6b67bd08e830047345f96e715325c99270c45f077c', payload_hash: 'a234e9bc7ce73a34f87921058accfd27e2d8c23aa80a984cc8ae726225d1d37c', canonical_hash: '7d7d9a1b9a0a17e11c91b45628468b30951856f3fd942e97dd7a465d9a9061f5' },
      { entry_hash: 'cc653571b8b775bdd452399737dbc6f68b93867a16ce7d81ce1120d0a1134f8a', payload_hash: '346ded052d99ff0a52d2b1bc3cde474f925112665ce8f960d3e5cc24f5bd39a7', canonical_hash: '8dee3a4ccb76d9999fd8d74d10c759ac551e3d50f7b6a2b68553c86c24559d45' },
      { entry_hash: '04aa3ded91283ed7d1aaa6ddceec6033f0dc5fa43e3eba81d9701635c3a2aede', payload_hash: 'a4629faf5acc4fc4d1852c1b7c67bc4393ac5ef58b0ea5f743eee61c7c5693c5', canonical_hash: '6ae8a6899ce37aa3292c36031c505506b7e0c77e651e352a2849ea5d6d4741a5' },
      { entry_hash: 'fb407663b7b9c3e48c04c651d83db57bffeb27414fbd38dfd37c9022f68c7dae', payload_hash: '401e61bf956bf48da588cc6a65ffe32b7936d6caf0bdc58816f50e04726f93b0', canonical_hash: 'ad56a8774ef6fc4b362c2ea8dd0926070485af1d598312d2f5fd31de420b0d8c' },
      { entry_hash: '43f33dd67c34f6f6e4541882f65762ae9077a856fd8bd2dd579d567d522f2c33', payload_hash: '0a2e3fa0e851a1b70dce3a1d9014fe7461802f703c1a706c16be0c22fd77ff8a', canonical_hash: 'b94d71ffbd6d537d24a22e2a982b66d6aa116c470757b6ebc1d556d1ff35347d' },
    ],
  },
];

const knownDefect = (ledger, computed, entryOk) =>
  (entryOk && KNOWN_DEFECTS.find((d) => d.entries.some((x) => x.entry_hash === ledger.entry_hash && x.payload_hash === ledger.payload_hash && x.canonical_hash === computed))) || null;
const defectWords = (d) => ` (known defect, see erratum ${d.erratum}: ${d.cause})`;

const LEDGER_V2 = { payload: 'xyntherium/ledger/payload/v2\n', entry: 'xyntherium/ledger/entry/v2\n' };

const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
/** An entry's number: a whole number from 1 on, or one written as text, as an export may. Null for anything else. */
const seqOf = (x) => ((Number.isSafeInteger(x) && x >= 1) || (typeof x === 'string' && /^[1-9][0-9]{0,14}$/.test(x)) ? Number(x) : null);
/** What is not a ledger entry about these fields, or null. The entry's hash covers them as text, so what is not text or a number has none. */
function notAnEntry(ledger, requestId) {
  if (seqOf(ledger.seq) === null) return 'its number (seq) is not one';
  if (typeof requestId !== 'string' || !requestId) return 'it has no request_id';
  const before = ledger.prev_hash ?? null;
  if (before !== null && before !== 'GENESIS' && !(typeof before === 'string' && /^[0-9a-f]{64}$/.test(before))) return 'its prev_hash is not a hash';
  return null;
}

function hashesOf(what, requestId, ledger, payload) {
  const wrong = notAnEntry(ledger, requestId);
  if (wrong) return { payloadOk: false, entryOk: false, problems: [`${what}: not a ledger entry: ${wrong}`], known: null };
  const problems = [];
  const v = ledger.hash_v === undefined || ledger.hash_v === null || ledger.hash_v === 1 ? 1 : ledger.hash_v === 2 ? 2 : null;
  if (v === null) return { payloadOk: false, entryOk: false, problems: [`${what}: unknown hash version ${JSON.stringify(ledger.hash_v)}`], known: null };
  let payloadOk = false;
  let computed = null;
  try {
    computed = sha256(Buffer.from((v === 2 ? LEDGER_V2.payload : '') + jcs(payload), 'utf8'));
    payloadOk = computed === ledger.payload_hash;
  } catch (e) {
    problems.push(`${what}: ${e.message}`);
  }
  const entryOk = sha256(`${v === 2 ? LEDGER_V2.entry : ''}${ledger.prev_hash ?? 'GENESIS'}|${ledger.payload_hash}|${ledger.seq}|${requestId}`) === ledger.entry_hash;
  const known = payloadOk ? null : knownDefect(ledger, computed, entryOk);
  if (!payloadOk) problems.push(`${what}: the payload does not match payload_hash${known ? defectWords(known) : ''}`);
  if (!entryOk) problems.push(`${what}: entry_hash does not follow from prev_hash, payload_hash, seq and request_id`);
  return { payloadOk, entryOk, problems, known };
}

// --- VERSION 2 (xyntherium.receipt/2): what the entry says beyond version 1, and whether it holds together. ---
const text = (x) => typeof x === 'string' && x.length > 0;
const hex = (x, n = 64) => typeof x === 'string' && x.length === n && /^[0-9a-f]+$/.test(x);
const digest = (alg, b) => createHash(alg).update(b).digest();
const sha = (b) => digest('sha256', b);
const un64 = (s) => Buffer.from(typeof s === 'string' ? s : '', 'base64url');

// An outside authority's time (RFC 3161), read strictly: DER with definite, shortest lengths, and nothing past the end.
/** SHA-256 of each root's public key (SubjectPublicKeyInfo): DigiCert Trusted Root G4, Sectigo Public Time Stamping Root R46. */
const ROOTS = Object.freeze({
  digicert: '59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c',
  sectigo: 'a4db8668c6796ebf476ddc5ace453a9260dbd4dbb09f51ecec9a839003824795',
});

function read(b, at = 0) {
  if (at + 2 > b.length) throw new Error('DER ends early');
  const tag = b[at];
  if ((tag & 0x1f) === 0x1f) throw new Error('a DER tag this does not read');
  let len = b[at + 1];
  let head = 2;
  if (len === 0x80) throw new Error('an indefinite DER length');
  if (len > 0x80) {
    const n = len & 0x7f;
    if (n > 4 || at + 2 + n > b.length || b[at + 2] === 0) throw new Error('a DER length this does not read');
    len = b.readUIntBE(at + 2, n);
    if (len < 0x80) throw new Error('a DER length that is not the shortest');
    head += n;
  }
  const end = at + head + len;
  if (end > b.length) throw new Error('DER ends early');
  return { node: { tag, raw: b.subarray(at, end), body: b.subarray(at + head, end) }, next: end };
}
function kids(n) {
  const out = [];
  for (let at = 0; at < n.body.length; ) {
    const r = read(n.body, at);
    out.push(r.node);
    at = r.next;
  }
  return out;
}
const want = (n, tag, what) => {
  if (!n || n.tag !== tag) throw new Error(`no ${what}`);
  return n;
};
function oid(n) {
  const out = [];
  let v = 0;
  for (const x of want(n, 0x06, 'object identifier').body) {
    v = v * 128 + (x & 0x7f);
    if (!(x & 0x80)) {
      out.push(v);
      v = 0;
    }
  }
  const first = out[0] < 40 ? 0 : out[0] < 80 ? 1 : 2;
  return [first, out[0] - first * 40, ...out.slice(1)].join('.');
}
const HASH = { '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512' };
/** RSA with a hash of its own, or plain RSA, which takes the signer's. */
const RSA = { '1.2.840.113549.1.1.1': null, '1.2.840.113549.1.1.11': 'sha256', '1.2.840.113549.1.1.12': 'sha384', '1.2.840.113549.1.1.13': 'sha512' };
const OID = { signedData: '1.2.840.113549.1.7.2', tstInfo: '1.2.840.113549.1.9.16.1.4', contentType: '1.2.840.113549.1.9.3', digest: '1.2.840.113549.1.9.4', certV1: '1.2.840.113549.1.9.16.2.12', certV2: '1.2.840.113549.1.9.16.2.47', stamping: '1.3.6.1.5.5.7.3.8' };

/** Read and check one token (a CMS ContentInfo) over this hash. Throws, saying what is wrong. */
function readToken(token, hash, o = {}) {
  const top = read(token);
  if (top.next !== token.length) throw new Error('something follows the token');
  const [type, content] = kids(want(top.node, 0x30, 'token'));
  if (oid(type) !== OID.signedData) throw new Error('it is not signed data');
  const signed = kids(kids(want(content, 0xa0, 'signed data'))[0]);
  const encap = kids(want(signed[2], 0x30, 'content'));
  if (oid(encap[0]) !== OID.tstInfo) throw new Error('what is signed is not a time stamp');
  const info = want(kids(want(encap[1], 0xa0, 'content'))[0], 0x04, 'content').body;
  const certs = kids(want(signed[3], 0xa0, 'certificates')).filter((c) => c.tag === 0x30).map((c) => new X509Certificate(c.raw));
  const signers = kids(want(signed[signed.length - 1], 0x31, 'signer'));
  if (signers.length !== 1) throw new Error('it does not have one signer');

  // The signer's statement about the content, and their signature over the statement.
  const s = kids(signers[0]);
  const alg = HASH[oid(kids(s[2])[0])];
  if (!alg) throw new Error('a hash this does not read');
  const attrs = want(s[3], 0xa0, 'signed attributes');
  const attr = (id) => {
    const found = kids(attrs).map(kids).filter((a) => oid(a[0]) === id);
    if (found.length > 1) throw new Error('an attribute is there twice');
    return found[0] && kids(want(found[0][1], 0x31, 'attribute'))[0];
  };
  const ct = attr(OID.contentType);
  if (!ct || oid(ct) !== OID.tstInfo) throw new Error('the signer signed another kind of content');
  if (!want(attr(OID.digest), 0x04, 'content digest').body.equals(digest(alg, info))) throw new Error('the content is not what the signer signed');
  const signature = want(s[5], 0x04, 'signature').body;
  const rsa = RSA[oid(kids(s[4])[0])];
  if (rsa === undefined) throw new Error('a signature this does not read');
  // Signed as a SET, stored with a tag of its own.
  const statement = Buffer.concat([Buffer.of(0x31), attrs.raw.subarray(1)]);
  const signer = certs.find((c) => edVerify(rsa ?? alg, statement, c.publicKey, signature));
  if (!signer) throw new Error('no certificate in it made the signature');
  const named = attr(OID.certV2) ?? attr(OID.certV1);
  if (!named || !['sha256', 'sha1', 'sha384', 'sha512'].some((h) => named.raw.includes(digest(h, signer.raw)))) throw new Error('the signer does not name this certificate');

  const t = kids(read(info).node);
  const imprint = kids(want(t[2], 0x30, 'imprint'));
  if (HASH[oid(kids(imprint[0])[0])] !== 'sha256' || !want(imprint[1], 0x04, 'imprint').body.equals(hash)) throw new Error('it is for another hash');
  const g = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d{1,9}))?Z$/.exec(want(t[4], 0x18, 'time').body.toString('latin1'));
  if (!g) throw new Error('its time could not be read');
  const at = new Date(`${g[1]}-${g[2]}-${g[3]}T${g[4]}:${g[5]}:${g[6]}.${(g[7] ?? '').padEnd(3, '0').slice(0, 3)}Z`);
  if (!Number.isFinite(at.getTime())) throw new Error('its time could not be read');

  // The certificate, and the way up to a root we know.
  if (!(signer.keyUsage ?? []).includes(OID.stamping)) throw new Error('its certificate is not for time stamping');
  const roots = Object.entries(o.roots ?? ROOTS);
  let c = signer;
  for (let up = 0; up < 6; up++) {
    if (at < new Date(c.validFrom) || at > new Date(c.validTo)) throw new Error('a certificate was not good at that time');
    const root = roots.find(([, pin]) => pin === digest('sha256', c.publicKey.export({ type: 'spki', format: 'der' })).toString('hex'));
    if (root) return { at: at.toISOString(), serial: want(t[3], 0x02, 'serial').body.toString('hex'), policy: oid(t[1]), authority: root[0] };
    const issuer = certs.find((x) => x !== c && x.ca && c.checkIssued(x) && c.verify(x.publicKey));
    if (!issuer) break;
    c = issuer;
  }
  throw new Error('it does not lead to an authority we know');
}

const RECHECKS = ['approval', 'authority', 'budget', 'contract', 'payment', 'revocation', 'running_totals', 'safe_mode', 'stops', 'token_epoch'];

const SITE = 'https://www.xyntherium.com';
const short = (h) => `${h.slice(0, 12)}…`;

function checkFacts(r, o = {}) {
  const problems = [];
  const facts = [];
  const bad = (m) => problems.push(m);
  // The keys, as they stood when they signed.
  const sw = isObj(r.signed_with) ? r.signed_with : {};
  const signers = [sw, ...(Array.isArray(sw.also) ? sw.also : [])];
  const ks = Array.isArray(r.key_status) ? r.key_status : [];
  if (ks.length !== signers.length || ks.some((k, i) => !isObj(k) || k.alg !== signers[i]?.alg || k.key_id !== signers[i]?.key_id)) bad('key_status does not name the keys that signed this');
  else {
    // "unlisted": a key we don't publish, which the signature check already refuses unless you trust it yourself.
    for (const k of ks) if (k.status !== 'active' && k.status !== 'unlisted') bad(`key ${String(k.key_id)} was ${String(k.status)} when it signed`);
    facts.push(`when they signed, the keys were ${ks.map((k) => `${String(k.key_id)} ${String(k.status)}`).join(', ')}`);
  }

  const p = isObj(r.payload) ? r.payload : {};
  const epoch = () => {
    if (p.token_epoch !== null && !hex(p.token_epoch, 32)) bad('token_epoch is not one');
    else facts.push(p.token_epoch === null ? 'no token epoch' : `token epoch ${short(p.token_epoch)}`);
  };
  switch (p.schema_version) {
    case 'gate.decision/2': {
      const v = isObj(p.versions) ? p.versions : {};
      if (!text(v.gate) || !text(v.interlock)) bad('the versions that decided are missing');
      const pol = isObj(p.policy) ? p.policy : {};
      const c = pol.contract;
      if (c !== null && !(isObj(c) && text(c.format) && (c.key === null || text(c.key)) && (c.version === null || Number.isInteger(c.version)))) bad('the policy contract is not named');
      else if (text(v.gate) && text(v.interlock)) facts.push(`decided by ${String(v.gate)} and ${String(v.interlock)}${c === null ? ', with no policy contract' : `, policy ${isObj(c) && c.key !== null ? `${String(c.key)} version ${String(c.version)}` : 'sent with the request'}`}`);
      const a = isObj(p.approval) ? p.approval : null;
      if (a?.signers !== undefined) {
        if (!Array.isArray(a.signers) || !a.signers.length || a.signers.some((s) => !isObj(s) || !hex(s.approver_key) || !hex(s.entry_hash) || (s.screen_hash !== null && !hex(s.screen_hash)))) bad('how the approvers signed could not be read');
        else {
          const keys = a.signers.map((s) => s.approver_key);
          if (new Set(keys).size !== keys.length || keys.some((k) => k !== a.approver_key && k !== a.second_key)) bad('the approvers named do not match');
          for (const s of a.signers) facts.push(`approved by key ${short(String(s.approver_key))}, ${s.user_verified === true ? 'verified by their passkey' : 'with no passkey'}${isObj(s.signed_in) ? `, signed in by ${String(s.signed_in.method)}` : ''}${s.screen_hash ? `, shown ${short(String(s.screen_hash))}` : ''}`);
        }
      }
      break;
    }
    case 'gate.approval/2':
    case 'gate.refusal/2':
      answer(p, o, bad, facts);
      break;
    case 'gate.issued/2':
      epoch();
      break;
    case 'gate.token_spent/2': {
      epoch();
      const c = isObj(p.rechecks) ? p.rechecks : {};
      const wrong = RECHECKS.filter((k) => c[k] !== 'passed' && c[k] !== 'not_applicable');
      if (wrong.length) bad(`spent, and these checks at the spend are not shown as passed: ${wrong.join(', ')}`);
      else facts.push(`checked again at the spend: ${RECHECKS.filter((k) => c[k] === 'passed').join(', ')}`);
      break;
    }
    case 'gate.payment_state/2': {
      const out = isObj(p.outcome) ? p.outcome : {};
      if (typeof out.confirmed !== 'boolean' || ![null, 'unsafe', 'safe', 'finalized'].includes(out.finality) || ![out.settled_minor, out.returned_minor].every((n) => typeof n === 'string' && /^[0-9]+$/.test(n))) bad('the outcome could not be read');
      else facts.push(`${String(p.to)}, ${out.confirmed ? 'confirmed by a source other than the payout service' : 'not confirmed by a source other than the payout service'}${out.finality ? `, block ${String(out.finality)}` : ''}`);
      const y = isObj(p.payee) ? p.payee : {};
      const said = { known_details: 'the payee’s account details were known and past their wait', no_details: 'no account details were given to check', not_checked: 'the payee was not checked: no decision was behind this payment' }[String(y.check)];
      if (!said || (y.version !== null && !Number.isInteger(y.version))) bad('the payee check could not be read');
      else facts.push(said);
      if (p.fx !== null) {
        const f = isObj(p.fx) ? p.fx : {};
        let is = null;
        try {
          is = sha(jcs({ v: 1, kind: 'rates', body: { base: f.base, rates: f.rates, drift_bps: f.drift_bps } })).toString('hex');
        } catch {
          is = null;
        }
        if (is === null || is !== f.hash) bad('the exchange rates are not the ones their hash names');
        else facts.push(`exchange rates version ${String(f.version)}, in ${String(f.base)}`);
      }
      break;
    }
    case 'ledger.checkpoint/2': {
      if (p.timestamp === null) {
        facts.push('no outside time stamp: no authority answered');
        break;
      }
      const t = isObj(p.timestamp) ? p.timestamp : {};
      const hash = sha(jcs({ v: 1, kind: 'xyntherium.checkpoint_timestamp', as_of: p.as_of, root: p.root, prev_root: p.prev_root, leaves_entry_hash: p.leaves_entry_hash }));
      try {
        if (t.format !== 'rfc3161' || t.statement_hash !== hash.toString('hex')) throw new Error('it is for another checkpoint');
        const got = readToken(Buffer.from(String(t.token), 'base64'), hash);
        if (got.at !== t.at || got.serial !== t.serial || got.authority !== t.authority) throw new Error('it does not say what the checkpoint says it does');
        const late = Date.parse(got.at) - (timeOf(p.as_of) ?? NaN);
        if (!(late >= -300_000 && late <= 3_600_000)) throw new Error('its time is not the checkpoint’s');
        facts.push(`existed at ${got.at}, says ${got.authority}`);
      } catch (e) {
        bad(`the time stamp does not hold: ${e instanceof Error ? e.message : 'it could not be read'}`);
      }
      break;
    }
    default:
      // Version 3 is every entry's receipt: one whose entry says nothing more has only its keys' status to check.
      if (r.schema !== 'xyntherium.receipt/3') bad('a version 2 receipt of an entry that has no version 2');
  }
  return { problems, facts };
}

/** An approver's answer: their passkey's signature over the words, with the person verified, and their screen. */
function answer(p, o, bad, facts) {
  if (!hex(p.screen_hash)) bad('the approver’s screen is missing');
  const browser = un64(p.approver_public_key);
  if (browser.length !== 32 || sha(browser).toString('hex') !== p.approver_key) bad('the approver’s key is not the one named');
  const k = isObj(p.passkey) ? p.passkey : {};
  const [ad, cd, sig, spki] = [un64(k.authenticator_data), un64(k.client_data), un64(k.signature), un64(k.public_key)];
  let client = {};
  try {
    client = JSON.parse(cd.toString('utf8'));
  } catch {
    client = {};
  }
  let ok = false;
  try {
    const statement = Buffer.concat([ad, sha(cd)]);
    if (k.alg === -8) ok = spki.length === 44 && spki.subarray(0, 12).equals(SPKI) && ed25519Valid(spki.subarray(12), statement, sig);
    else {
      const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
      const kind = { [-7]: 'ec', [-257]: 'rsa' }[Number(k.alg)];
      ok = key.asymmetricKeyType === kind && edVerify('sha256', statement, key, sig);
    }
  } catch {
    ok = false;
  }
  const site = o.site ?? SITE;
  if (!ok) bad('the passkey’s signature does not match');
  else if (k.key !== sha(String(k.public_key)).toString('hex')) bad('the passkey is not the one named');
  else if (client.type !== 'webauthn.get' || client.origin !== site || !ad.subarray(0, 32).equals(sha(new URL(site).hostname))) bad('the passkey was used somewhere else');
  else if (ad.length < 37 || (ad[32] & 5) !== 5 || k.user_verified !== true) bad('the passkey did not verify the person');
  else facts.push(`the person was verified by their passkey (key ${short(String(k.key))})`);
  const t = isObj(p.took) ? p.took : {};
  const s = isObj(p.signed_in) ? p.signed_in : null;
  facts.push(`${s ? `signed in by ${String(s.method)} at ${String(s.at)}` : 'how they signed in was not recorded'}; ${typeof t.shown_ms === 'number' ? `answered ${String(t.shown_ms)} ms after it was shown` : 'how long they took was not measured'}${t.quick === true ? ', too fast to read it' : ''}`);
  if (!o.account) {
    facts.push('to check the words they signed, give the account');
    return;
  }
  const approval = p.schema_version === 'gate.approval/2';
  const words = jcs({ v: 2, kind: approval ? 'xyn.gate.approval' : 'xyn.gate.refusal', account: o.account, decision_id: p.decision_id, action_hash: p.action_hash, screen_hash: p.screen_hash, ...(approval ? { expires_at: p.expires_at } : {}) });
  let signed = false;
  try {
    signed = ed25519Valid(browser, Buffer.from(words, 'utf8'), un64(p.signature));
  } catch {
    signed = false;
  }
  if (client.challenge !== sha(words).toString('base64url') || !signed) bad('the approver did not sign these words for this account');
  else facts.push('both their keys signed these words');
}

/**
 * Check one signed receipt. `trusted` is a list of raw Ed25519 public keys (Buffers), resolved by the key
 * id the receipt names. `opts`: { referenceId, expectVerdict, at (ms), published, pqKeys } — `published`
 * is the Ed25519 key list with its dates ({ key_id, status, since, until, hybrid_from }); `pqKeys` is the
 * list of post-quantum keys you trust ({ key_id, alg, public_key, until }), under which a hybrid
 * receipt's second signature is checked. With no pqKeys, a hybrid receipt cannot be verified and fails.
 */
export function checkReceipt(signed, trusted, opts = {}) {
  const problems = [];
  const r = signed?.receipt;
  const sig = signed?.signature;
  if (!isObj(r) || !isObj(sig) || (r.schema !== SCHEMA && r.schema !== SCHEMA_V2 && r.schema !== SCHEMA_V3)) return { ok: false, receipt_id: r?.receipt_id ?? null, known_defect: null, facts: [], problems: ['not a xyntherium.receipt file'] };
  let keyId = null;
  try {
    keyId = keyIdOf(publicRaw(sig.public_key));
  } catch {
    keyId = null;
  }
  let message = null;
  try {
    message = jcs(r);
  } catch (e) {
    problems.push(`receipt: ${e.message}`);
  }
  // A list of objects, or nothing at all (absent or null). Anything else is a problem, and is read as nothing.
  const listOf = (x, what) => {
    if (x === undefined || x === null) return [];
    if (Array.isArray(x) && x.every(isObj)) return x;
    problems.push(`${what} is not a list of objects`);
    return [];
  };
  const signatures = listOf(signed.signatures, 'signatures');
  const countersigned = listOf(signed.countersignatures, 'countersignatures');
  const later = listOf(r.related, 'related');
  // What the receipt says signed it, from INSIDE the signed bytes. A receipt that says nothing is
  // read as Ed25519 under the key its signature names.
  const statesItsKey = !!r.signed_with && typeof r.signed_with.alg === 'string' && typeof r.signed_with.key_id === 'string';
  const alg = statesItsKey ? r.signed_with.alg : DEFAULT_ALG;
  if (statesItsKey && (r.signed_with.alg !== sig.alg || r.signed_with.key_id !== sig.key_id))
    problems.push(`the receipt says it was signed with ${r.signed_with.alg} by ${r.signed_with.key_id}, and the signature beside it says ${sig.alg} by ${sig.key_id}`);
  const understood = ALGORITHMS.includes(alg);
  if (!understood) problems.push(`this script does not implement ${alg}, so it cannot check this signature`);
  // Resolved by key id, not by trying every key held.
  const known = trusted.find((k) => keyIdOf(k) === sig.key_id) ?? null;
  // A key id is 64 bits of a hash: a name to look a key up by, not something to trust. When the id is on
  // the list, the key in the receipt must BE the listed key, byte for byte.
  let isListed = false;
  if (known) {
    try {
      isListed = Buffer.from(known).equals(publicRaw(sig.public_key));
    } catch {
      isListed = false;
    }
    if (!isListed) problems.push(`key ${sig.key_id} is published, and the key in this receipt is not it`);
  }
  // Pinned to its algorithm: a key published for another algorithm never stands in for this one.
  const pinned = (opts.published ?? []).find((x) => x.key_id === sig.key_id);
  if (pinned && pinned.alg !== undefined && pinned.alg !== alg) problems.push(`key ${sig.key_id} is published for ${pinned.alg}, not for ${alg}`);
  const valid = understood && message !== null && keyId !== null && keyId === sig.key_id && sig.alg === alg && (!known || isListed) && signatureValid(message, sig.value, sig.public_key);
  const signature = !valid ? 'invalid' : known ? 'valid' : 'untrusted_key';
  if (signature === 'invalid' && understood) problems.push('the signature does not match the receipt');
  if (signature === 'untrusted_key') problems.push(`the signature is valid, but under key ${keyId}, which is not on the list of keys you trust`);
  const listed = (opts.published ?? []).find((x) => x.key_id === sig.key_id) ?? null;
  // The keys' days: none signs a record made after it stopped, and one newer than the record says which day it signed.
  const signers = signature === 'valid' && listed ? [listed] : [];

  // HYBRID: every further signature the receipt names inside its signed bytes must be present and must
  // verify, under the key PUBLISHED for its key id. Both signatures, never either.
  const pqKeys = opts.pqKeys ?? [];
  const pqKeyFor = (a, id) => {
    const k = pqKeys.find((x) => x.key_id === id && x.alg === a);
    if (!k) return null;
    try {
      const raw = fromBase64(k.public_key);
      return keyIdOf(raw) === k.key_id ? { key: k, raw } : null;
    } catch {
      return null;
    }
  };
  const named = r.signed_with?.also;
  let claimed = [];
  if (named !== undefined) {
    if (Array.isArray(named) && named.length > 0 && named.every((c) => !!c && typeof c.alg === 'string' && typeof c.key_id === 'string')) claimed = named;
    else problems.push('signed_with.also is not a list of { alg, key_id }, so what else signed this receipt cannot be read');
  }
  // VERSION 3: the suite, from inside the signed bytes. It is one this script knows and accepts, and the signatures named
  // are exactly the suite's; the loop below then requires every one of them. Versions 1 and 2 name no suite.
  const v3 = r.schema === SCHEMA_V3;
  const named3 = r.signed_with?.suite;
  const suite = v3 && typeof named3 === 'string' ? named3 : null;
  if (v3) {
    const wrong = suiteProblem(named3, [alg, ...claimed.map((c) => c.alg)], opts.acceptedSuites ?? ACCEPTED_SUITES);
    if (wrong) problems.push(`signature suite: ${wrong}`);
  } else if (named3 !== undefined) problems.push('signature suite: a version 1 or 2 receipt names none, and this one does');
  const pqAllowed = v3 ? SUITE_PQ_ALGORITHMS : PQ_ALGORITHMS;
  const also = [];
  const accounted = new Set();
  for (const c of claimed) {
    const entry = signatures.find((x) => x.alg === c.alg && x.key_id === c.key_id);
    if (entry) accounted.add(entry);
    let state;
    if (!pqAllowed.includes(c.alg)) {
      state = 'not_implemented';
      problems.push(`the receipt says it is also signed with ${c.alg}, which this script does not implement, so the receipt cannot be verified`);
    } else if (!entry || typeof entry.value !== 'string') {
      state = 'missing';
      problems.push(`the receipt says it is also signed with ${c.alg} by key ${c.key_id}, and that signature is missing`);
    } else {
      const pk = pqKeyFor(c.alg, c.key_id);
      const checked = pk && message !== null ? pqSignatureValid(c.alg, message, entry.value, pk.raw) : null;
      if (!pk) {
        state = 'untrusted_key';
        const other = pqKeys.find((x) => x.key_id === c.key_id) ?? (opts.published ?? []).find((x) => x.key_id === c.key_id);
        problems.push(other && (other.alg ?? 'Ed25519') !== c.alg ? `the ${c.alg} signature names key ${c.key_id}, which is published for ${other.alg ?? 'Ed25519'}, not for ${c.alg}` : `the ${c.alg} signature is by key ${c.key_id}, which is not on the list of keys you trust, so it cannot be checked`);
      } else if (!checked || !checked.ok) {
        state = 'invalid';
        problems.push(checked?.disagree ? `the ${c.alg} signature by key ${c.key_id}: this script and Node's own implementation disagree, so it is not accepted` : `the ${c.alg} signature by key ${c.key_id} does not match the receipt`);
      } else {
        state = 'valid';
        signers.push(pk.key);
      }
    }
    also.push({ alg: c.alg, key_id: c.key_id, state });
  }
  problems.push(...signingDayProblems(r, signers));
  // A record made after hybrid signing began must be hybrid. Before it, Ed25519 alone is what there was.
  // One that does not say when it was made, in a time that can be read, is not taken to be from before.
  const madeAt = timeOf(r.issued_at);
  if (signature === 'valid' && claimed.length === 0 && listed?.hybrid_from && !(madeAt !== null && madeAt < Date.parse(listed.hybrid_from)))
    problems.push(`records made from ${listed.hybrid_from} on are signed with ML-DSA as well as Ed25519, and this one, made ${r.issued_at}, carries Ed25519 alone`);
  // Any further signature appended over the same bytes.
  const notUnderstood = [];
  for (const extra of signatures) {
    if (accounted.has(extra)) continue;
    // Only the first signature itself is skipped; one reusing its value under another key is checked.
    if (extra.value === sig.value && extra.alg === sig.alg && extra.key_id === sig.key_id && extra.public_key === sig.public_key) continue;
    if (pqAllowed.includes(extra.alg)) {
      // A post-quantum signature the receipt does not name: understood here, so it must verify under a listed key.
      const pk = pqKeyFor(extra.alg, extra.key_id);
      if (!pk) problems.push(`the additional ${extra.alg} signature by ${extra.key_id} cannot be checked: its key is not on the list of keys you trust`);
      else if (message === null || !pqSignatureValid(extra.alg, message, extra.value, pk.raw).ok) problems.push(`the additional ${extra.alg} signature by ${extra.key_id} does not match the receipt`);
      continue;
    }
    if (!ALGORITHMS.includes(extra.alg)) {
      notUnderstood.push({ alg: String(extra.alg), key_id: String(extra.key_id) });
      continue;
    }
    let ok = false;
    try {
      ok = keyIdOf(publicRaw(extra.public_key)) === extra.key_id && message !== null && signatureValid(message, extra.value, extra.public_key);
    } catch {
      ok = false;
    }
    if (!ok) problems.push(`the additional ${extra.alg} signature by ${extra.key_id} does not match the receipt`);
  }
  const ledger = isObj(r.ledger) ? r.ledger : {};
  const main = hashesOf('receipt', r.request_id, ledger, r.payload);
  problems.push(...main.problems);
  const defects = main.known ? [main.known] : [];
  later.forEach((x, i) => {
    const itsLedger = isObj(x.ledger) ? x.ledger : {};
    const h = hashesOf(`related[${i}]`, x.request_id, itsLedger, x.payload);
    problems.push(...h.problems);
    if (h.known) defects.push(h.known);
    if (!(seqOf(itsLedger.seq) > (seqOf(ledger.seq) ?? NaN))) problems.push(`related[${i}]: it is not after the result in the chain`);
  });
  // The binding: inside the signed payload, so it can't be changed without breaking the signature.
  const payload = isObj(r.payload) ? r.payload : {};
  const referenceId = typeof payload.reference_id === 'string' ? payload.reference_id : null;
  const expiresAt = typeof payload.expires_at === 'string' ? payload.expires_at : null;
  const at = opts.at ?? Date.now();
  const until = timeOf(expiresAt);
  const expired = expiresAt !== null && !(until !== null && until > at);
  if (expired) problems.push(`expired: expires_at is ${expiresAt}, and the time checked is ${new Date(at).toISOString()}`);
  if (opts.referenceId != null && referenceId !== opts.referenceId) problems.push(`reference_id is ${referenceId === null ? 'not set' : JSON.stringify(referenceId)}, not ${JSON.stringify(opts.referenceId)}`);
  if (opts.expectVerdict != null && r.verdict !== opts.expectVerdict) problems.push(`the verdict is ${JSON.stringify(r.verdict ?? null)}, not ${JSON.stringify(opts.expectVerdict)}`);
  const countersignatures = countersigned.map((c) => {
    let ok = false;
    try {
      ok = keyIdOf(publicRaw(c.public_key)) === c.key_id && signatureValid(jcs({ receipt: r, signature: sig }), c.value, c.public_key);
    } catch {
      ok = false;
    }
    if (!ok) problems.push(`countersignature ${c.key_id}: does not match`);
    return { key_id: c.key_id, valid: ok, label: c.label ?? null, signed_at: c.signed_at ?? null };
  });
  const said = r.schema === SCHEMA_V2 || v3 ? checkFacts(r, opts) : { problems: [], facts: [] };
  problems.push(...said.problems);
  return {
    ok: problems.length === 0,
    receipt_id: r.receipt_id,
    schema: r.schema,
    kind: r.kind,
    verdict: r.verdict ?? null,
    issued_at: r.issued_at,
    engine: r.engine ?? null,
    chain: ledger.chain ?? null,
    seq: ledger.seq ?? null,
    signature,
    key_id: keyId,
    alg,
    states_its_key: statesItsKey,
    // What the signed bytes say protects this receipt: 'hybrid' (Ed25519 and a post-quantum signature,
    // both required) or 'classical-only' (Ed25519 alone: every receipt made before 2026-12-07).
    protection: named !== undefined ? 'hybrid' : 'classical-only',
    // Version 3: the signature suite it names inside its signed bytes. Null for versions 1 and 2.
    suite,
    also,
    not_understood: notUnderstood,
    // When the signing key was in use, from the published list. A retired key's receipts still
    // verify: `until` says when it stopped signing, not when its receipts stopped counting.
    key: (() => {
      const k = (opts.published ?? []).find((x) => x.key_id === sig.key_id);
      return k ? { status: k.status ?? null, since: k.since ?? null, until: k.until ?? null } : null;
    })(),
    payload_hash_matches: main.payloadOk,
    entry_hash_matches: main.entryOk,
    related: later.length,
    countersignatures,
    reference_id: referenceId,
    expires_at: expiresAt,
    expired,
    // Set when a known defect is ALL that is wrong: the signatures verify and the chain holds, and the payload's hash
    // still does not verify, so `ok` is false.
    known_defect: defects.length > 0 && defects.length === problems.length ? { erratum: defects[0].erratum, cause: defects[0].cause } : null,
    // Version 2: what the entry says, in words, each checked above.
    facts: said.facts,
    problems,
  };
}

/** Across the receipts given: within one chain, an entry that directly follows another must carry its hash. */
export function checkLinks(receipts) {
  const byChain = new Map();
  for (const s of receipts) {
    const r = s?.receipt;
    if (!isObj(r?.ledger)) continue;
    const chain = r.ledger.chain ?? '(chain not recorded)';
    const entries = byChain.get(chain) ?? new Map();
    // What has no number has no place here, and has failed its own check already.
    for (const e of [r, ...(Array.isArray(r.related) ? r.related : [])]) if (isObj(e?.ledger) && seqOf(e.ledger.seq) !== null) entries.set(seqOf(e.ledger.seq), e.ledger);
    if (entries.size) byChain.set(chain, entries);
  }
  const out = [];
  for (const [chain, entries] of byChain) {
    const seqs = [...entries.keys()].sort((a, b) => a - b);
    let linked = 0;
    let gaps = 0;
    const problems = [];
    for (let i = 1; i < seqs.length; i++) {
      if (seqs[i] !== seqs[i - 1] + 1) {
        gaps++;
        continue;
      }
      if (entries.get(seqs[i]).prev_hash === entries.get(seqs[i - 1]).entry_hash) linked++;
      else problems.push(`chain ${chain}: entry ${seqs[i]} does not carry the hash of entry ${seqs[i - 1]} (one of them was altered, or they are not the same chain)`);
    }
    out.push({ chain, entries: seqs.length, first: seqs[0], last: seqs[seqs.length - 1], links_checked: linked + problems.length, links_ok: linked, gaps, problems });
  }
  return out;
}

/**
 * One action's lifecycle as one chain (every stage receipt names the previous stage's): the authorized receipt names
 * the contract approval and the gate decision it rests on; each later stage (dispatched, observed, outcome, reversed)
 * names the stage before it. A link that points to no receipt given, two receipts that claim the same predecessor,
 * or a stage whose predecessor is not of this action, fails.
 */
export function checkActionChains(receipts) {
  const items = receipts.map((s) => s?.receipt).filter((r) => r?.payload && r?.ledger?.payload_hash);
  const byHash = new Map(items.map((r) => [r.ledger.payload_hash, r]));
  const actions = new Map();
  for (const r of items) {
    const id = r.payload.action_id;
    if (typeof id !== 'string') continue;
    if (!actions.has(id)) actions.set(id, []);
    actions.get(id).push(r);
  }
  const out = [];
  for (const [action, rs] of actions) {
    const problems = [];
    const authorized = rs.filter((r) => r.payload.kind === 'agent_action');
    if (authorized.length !== 1) {
      out.push({ action, stages: [], ok: false, problems: [`expected exactly one authorized receipt for this action, found ${authorized.length}`] });
      continue;
    }
    const a = authorized[0];
    const links = a.payload.chain ?? null;
    if (!links) problems.push('the authorized receipt names no chain (it predates chaining)');
    else {
      for (const k of ['approval', 'gate_decision']) if (links[k] && !byHash.has(links[k])) problems.push(`the ${k.replace('_', ' ')} receipt it rests on was not given (${String(links[k]).slice(0, 12)}…)`);
    }
    const next = new Map();
    for (const r of rs) {
      if (r === a) continue;
      const p = r.payload.prev_stage_hash;
      if (typeof p !== 'string') { problems.push(`${r.payload.kind}: names no previous stage`); continue; }
      const prev = byHash.get(p);
      if (!prev) { problems.push(`${r.payload.kind}: its previous stage (${p.slice(0, 12)}…) was not given`); continue; }
      if (prev.payload.action_id !== action) { problems.push(`${r.payload.kind}: its previous stage belongs to another action`); continue; }
      if (next.has(p)) problems.push(`two stages both follow ${prev.payload.kind}: the chain forks`);
      next.set(p, r);
    }
    const stages = [...(links?.approval && byHash.has(links.approval) ? ['approval'] : []), ...(links?.gate_decision && byHash.has(links.gate_decision) ? ['gate_decision'] : []), a.payload.kind];
    const seen = new Set([a.ledger.payload_hash]);
    let cur = a;
    while (next.has(cur.ledger.payload_hash)) {
      cur = next.get(cur.ledger.payload_hash);
      if (seen.has(cur.ledger.payload_hash)) { problems.push('the chain loops'); break; }
      seen.add(cur.ledger.payload_hash);
      stages.push(cur.payload.kind);
    }
    const unreached = rs.filter((r) => !seen.has(r.ledger.payload_hash));
    if (unreached.length && !problems.length) problems.push(`${unreached.length} stage receipt(s) are not on the chain from the authorized receipt`);
    out.push({ action, stages, ok: problems.length === 0, problems });
  }
  return out;
}

/** Add your own signature, with your own key, over the receipt and Xyntherium's signature. */
/**
 * A run of ledger entries, as exported: [{ seq, request_id, payload, payload_hash, prev_hash, entry_hash, hash_v?,
 * redacted_at? }], in order. Each entry's hash must follow from its own fields and link to the entry before it.
 * A REDACTED entry (payload null and redacted_at set: its content removed under retention) still verifies: its entry
 * hash covers its payload hash, never the payload itself, so the chain holds; its payload cannot be checked against
 * its hash, and it is reported as redacted, never as a pass of its content.
 * A chain begins at entry 1. Entries that begin later still verify among themselves, and `first_seq` and
 * `missing_before` say where they begin and how many earlier entries are not here: whether those exist, were removed
 * or were left out of the file cannot be told from what was given.
 */
export function checkChain(entries) {
  const problems = [];
  let redacted = 0;
  let knownDefects = 0;
  let prev = null;
  for (const e of entries) {
    const what = `seq ${String(e?.seq)}`;
    const v = e?.hash_v === undefined || e?.hash_v === null || e?.hash_v === 1 ? 1 : e?.hash_v === 2 ? 2 : null;
    if (!e || typeof e !== 'object' || v === null || typeof e.payload_hash !== 'string' || typeof e.entry_hash !== 'string') {
      problems.push(`${what}: not a ledger entry (or an unknown hash version)`);
      prev = e;
      continue;
    }
    const wrong = notAnEntry(e, e.request_id);
    if (wrong) {
      problems.push(`${what}: not a ledger entry: ${wrong}`);
      prev = e;
      continue;
    }
    // Nothing comes before entry 1. An entry that says otherwise is not the first of its chain, and its number is wrong.
    if (seqOf(e.seq) === 1 && (e.prev_hash ?? 'GENESIS') !== 'GENESIS') problems.push(`${what}: it is entry 1, and it names an entry before it`);
    const isRedacted = e.payload === null && typeof e.redacted_at === 'string';
    if (isRedacted) redacted++;
    else {
      let ok = false;
      let computed = null;
      try {
        computed = sha256(Buffer.from((v === 2 ? LEDGER_V2.payload : '') + jcs(e.payload), 'utf8'));
        ok = computed === e.payload_hash;
      } catch {
        ok = false;
      }
      if (!ok) {
        const known = knownDefect(e, computed, sha256(`${v === 2 ? LEDGER_V2.entry : ''}${e.prev_hash ?? 'GENESIS'}|${e.payload_hash}|${e.seq}|${e.request_id}`) === e.entry_hash);
        if (known) knownDefects++;
        problems.push(`${what}: the payload does not match payload_hash${known ? defectWords(known) : ''}`);
      }
    }
    if (sha256(`${v === 2 ? LEDGER_V2.entry : ''}${e.prev_hash ?? 'GENESIS'}|${e.payload_hash}|${e.seq}|${e.request_id}`) !== e.entry_hash) problems.push(`${what}: entry_hash does not follow from prev_hash, payload_hash, seq and request_id`);
    if (prev && typeof prev === 'object') {
      if (seqOf(e.seq) !== (seqOf(prev.seq) ?? NaN) + 1) problems.push(`${what}: gap after seq ${String(prev.seq)}`);
      if (e.prev_hash !== prev.entry_hash) problems.push(`${what}: prev_hash does not link to seq ${String(prev.seq)}`);
    }
    prev = e;
  }
  const firstSeq = seqOf(entries[0]?.seq);
  return { ok: problems.length === 0, checked: entries.length, redacted, known_defects: knownDefects, first_seq: firstSeq, missing_before: firstSeq === null ? null : firstSeq - 1, problems };
}

/** The first line `chain` prints: the result, and, when the entries do not begin at entry 1, where they do begin. */
export function chainLine(r) {
  const result = r.ok ? 'VALID' : 'INVALID';
  const start = r.missing_before > 0 ? `${result} from entry ${r.first_seq}; ${r.missing_before} earlier ${r.missing_before === 1 ? 'entry is' : 'entries are'} not present` : `${result} chain`;
  return r.ok ? `${start}${r.missing_before > 0 ? '.' : ':'} ${r.checked} entries, ${r.redacted} redacted (content removed, hash kept)` : `${start}:\n  ${r.problems.join('\n  ')}`;
}

export function countersign(signed, privateKey, label) {
  const seed = privateSeed(privateKey);
  const key = createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8' });
  const pub = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(12);
  const value = b64url(edSign(null, Buffer.from(jcs({ receipt: signed.receipt, signature: signed.signature }), 'utf8'), key));
  const mine = { alg: 'Ed25519', key_id: keyIdOf(pub), public_key: b64url(pub), value, signed_at: new Date().toISOString(), ...(label ? { label: String(label).slice(0, 120) } : {}) };
  return { ...signed, countersignatures: [...(signed.countersignatures ?? []), mine] };
}

/** Every signed receipt in a file: one receipt, an API answer holding one, a list, or one per line. */
export function receiptsIn(text) {
  return receiptsCounted(text).receipts;
}

/** The receipts in a file, and how many items in it are not receipts at all (not an object): the run refuses those. */
export function receiptsCounted(text) {
  let skipped = 0;
  const pick = (v) => {
    if (Array.isArray(v)) return v.flatMap(pick);
    if (v && typeof v === 'object') return [v.signed_receipt ?? v];
    skipped += 1;
    return [];
  };
  let receipts;
  try {
    receipts = pick(readJson(text));
  } catch (e) {
    if (e instanceof Unreadable) throw e;
    skipped = 0;
    receipts = text
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .flatMap((l) => pick(readJson(l)));
  }
  return { receipts, skipped };
}

const readProblem = (e) => (e instanceof Unreadable ? e.message : e && e.code === 'ENOENT' ? 'no such file' : e && (e.code === 'EACCES' || e.code === 'EPERM') ? 'could not be read (permission denied)' : `could not be read (${(e && e.code) || 'error'})`);

/**
 * Every file the arguments name: a file, or every file in a folder and its subfolders, links followed, in name order.
 * Problems are what could not be taken as input: a path that does not exist or cannot be read, something that is neither
 * a file nor a folder, a folder with no files, and a folder reached a second time (a link loop). Nothing is passed over.
 */
export function inputFiles(paths) {
  const files = [];
  const problems = [];
  const seen = new Set();
  const walk = (p) => {
    let st;
    try {
      st = statSync(p);
    } catch (e) {
      problems.push(`${p}: ${readProblem(e)}`);
      return;
    }
    if (st.isFile()) return void files.push(p);
    if (!st.isDirectory()) return void problems.push(`${p}: neither a file nor a folder`);
    let real = p;
    try {
      real = realpathSync(p);
    } catch {
      // read below; the folder's own error says why
    }
    if (seen.has(real)) return void problems.push(`${p}: a folder already read (a link loop, or the same folder twice)`);
    seen.add(real);
    let names;
    try {
      names = readdirSync(p).sort();
    } catch (e) {
      return void problems.push(`${p}: the folder ${readProblem(e)}`);
    }
    const before = files.length + problems.length;
    for (const n of names) walk(join(p, n));
    if (files.length + problems.length === before) problems.push(`${p}: a folder with no files in it`);
  };
  for (const p of paths) walk(p);
  return { files, problems };
}

/** One file's JSON, or exit 2 saying why it could not be read: nothing is checked from an input that was not read. */
function readJsonOrExit(file, what) {
  let text;
  try {
    if (statSync(file).isDirectory()) throw Object.assign(new Error('folder'), { code: 'EISDIR' });
    text = textOf(readFileSync(file));
  } catch (e) {
    console.error(`${file}: ${e.code === 'EISDIR' ? `a folder; give the ${what} file itself` : readProblem(e)}. Nothing was checked.`);
    process.exit(2);
  }
  try {
    return readJson(text);
  } catch (e) {
    console.error(`${file}: ${e instanceof Unreadable ? e.message : 'not JSON'}. Nothing was checked.`);
    process.exit(2);
  }
}

function usage(code) {
  console.error('usage: node verify-receipt.mjs <receipt.json|folder>... [--key <public key>] [--keys <keys.json>] [--json] [--reference-id <id>] [--expect-verdict <verdict>] [--at <ISO time>] [--account <account id>] [--accept-suite <suite id>]\n       node verify-receipt.mjs hash <file> | hash --text "<text>"\n       node verify-receipt.mjs chain <entries.json> [--json]\n       node verify-receipt.mjs records-hash <request.json>\n       node verify-receipt.mjs keygen [--out <file>]\n       node verify-receipt.mjs countersign <receipt.json> --private-key-file <file> [--label <text>] [--out <file>]');
  process.exit(code);
}

function main(argv) {
  const args = [...argv];
  const flag = (name) => {
    const i = args.indexOf(name);
    if (i < 0) return null;
    const v = args[i + 1];
    if (v === undefined) usage(2);
    args.splice(i, 2);
    return v;
  };
  const cmd = args[0];
  if (!cmd || cmd === '--help' || cmd === '-h') usage(cmd ? 0 : 2);

  if (cmd === 'hash') {
    const text = flag('--text');
    if (text !== null) return console.log(sha256(Buffer.from(text, 'utf8')));
    if (!args[1]) usage(2);
    return console.log(sha256(readFileSync(args[1])));
  }

  if (cmd === 'chain') {
    if (!args[1]) usage(2);
    const v = readJsonOrExit(args[1], 'chain');
    const entries = Array.isArray(v) ? v : v && Array.isArray(v.entries) ? v.entries : null;
    if (!entries || entries.length === 0) {
      console.error(`${args[1]}: ${entries ? 'no entries' : 'not a chain export (a list of entries, or { "entries": [...] })'}. Nothing was checked.`);
      process.exit(2);
    }
    const r = checkChain(entries);
    if (args.includes('--json')) console.log(JSON.stringify(r));
    else console.log(chainLine(r));
    return process.exit(r.ok ? 0 : 1);
  }

  if (cmd === 'records-hash') {
    if (!args[1]) usage(2);
    const v = readJsonOrExit(args[1], 'request');
    try {
      return console.log(recordsHash(Array.isArray(v) ? v : v?.records));
    } catch (e) {
      console.error(`${args[1]}: ${e.message}. Nothing was hashed.`);
      return process.exit(2);
    }
  }

  if (cmd === 'keygen') {
    const out = flag('--out');
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const seed = b64url(privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(16));
    const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    if (out) {
      writeFileSync(out, `${seed}\n`, { mode: 0o600 });
      console.log(`Private key written to ${out} (keep it; it is never sent anywhere).`);
    } else console.log(`private_key ${seed}`);
    console.log(`public_key  ${b64url(pub)}`);
    console.log(`key_id      ${keyIdOf(pub)}`);
    return;
  }

  if (cmd === 'parts') {
    // Nothing is verified here. This writes what a verifier needs, so the signatures can be checked by
    // something that shares no code with this script:
    //   openssl pkeyutl -verify -pubin -inkey ed25519.pem   -rawin -in receipt.jcs -sigfile ed25519.sig
    //   openssl pkeyutl -verify -pubin -inkey ml-dsa-65.pem -rawin -in receipt.jcs -sigfile ml-dsa-65.sig
    const out = flag('--out');
    const keysFile = flag('--keys');
    const file = args[1];
    if (!file || !out) usage(2);
    const [signed] = receiptsIn(textOf(readFileSync(file)));
    const raw = fromBase64;
    const pem = (der) => `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`;
    const wrote = [];
    const put = (name, data) => (writeFileSync(`${out}/${name}`, data), wrote.push(name));
    put('receipt.jcs', Buffer.from(jcs(signed.receipt), 'utf8'));
    put('ed25519.sig', raw(signed.signature.value));
    put('ed25519.pem', pem(Buffer.concat([SPKI, publicRaw(signed.signature.public_key)])));
    const pqKeys = keysFile ? keyLists(readJsonOrExit(keysFile, 'keys')).pq_keys : TRUSTED_PQ_KEYS;
    for (const c of signed.receipt.signed_with?.also ?? []) {
      if (c.alg !== 'ML-DSA-65') continue;
      const entry = (signed.signatures ?? []).find((x) => x.alg === c.alg && x.key_id === c.key_id);
      const key = pqKeys.find((k) => k.key_id === c.key_id && k.alg === c.alg);
      if (entry) put('ml-dsa-65.sig', raw(entry.value));
      if (key) put('ml-dsa-65.pem', pem(Buffer.concat([MLDSA65_SPKI, raw(key.public_key)])));
    }
    console.log(`Wrote ${wrote.join(', ')} to ${out}. The keys are the ones the receipt names: trust them only if their key ids are published.`);
    return;
  }

  if (cmd === 'countersign') {
    const keyFile = flag('--private-key-file');
    const label = flag('--label');
    const out = flag('--out');
    const file = args[1];
    if (!file || !keyFile) usage(2);
    const [signed] = receiptsIn(textOf(readFileSync(file)));
    const check = checkReceipt(signed, TRUSTED_KEYS.map((k) => publicRaw(k.public_key)), { published: TRUSTED_KEYS, pqKeys: TRUSTED_PQ_KEYS });
    if (check.signature === 'invalid' || !check.payload_hash_matches || !check.entry_hash_matches) {
      console.error(`Not countersigned: this receipt does not check out (${check.problems.join('; ')}).`);
      process.exit(1);
    }
    const done = countersign(signed, readFileSync(keyFile, 'utf8'), label);
    writeFileSync(out ?? file, `${JSON.stringify(done, null, 2)}\n`);
    const mine = done.countersignatures[done.countersignatures.length - 1];
    console.log(`Countersigned with key ${mine.key_id}; written to ${out ?? file}.`);
    return;
  }

  const asJson = args.includes('--json');
  if (asJson) args.splice(args.indexOf('--json'), 1);
  const given = [];
  // --key takes the key itself (base64url, base64, hex or PEM) or a file that holds it.
  for (let k = flag('--key'); k !== null; k = flag('--key')) {
    let text = k;
    if (existsSync(k)) {
      try {
        text = readFileSync(k, 'utf8');
      } catch (e) {
        console.error(`${k}: ${readProblem(e)}. Nothing was checked.`);
        process.exit(2);
      }
    }
    given.push(publicRaw(text));
  }
  const keysFile = flag('--keys');
  // --keys takes the published list, dates and all: the key registry (https://www.xyntherium.com/v1/keys) or the receipt keys
  // (https://www.xyntherium.com/v1/receipts/keys: "keys" is Ed25519, "pq_keys" ML-DSA).
  const lists = keyLists(keysFile ? readJsonOrExit(keysFile, 'keys') : {});
  const fromFile = lists.keys;
  for (const k of fromFile) given.push(publicRaw(k.public_key));
  const trusted = given.length ? given : TRUSTED_KEYS.map((k) => publicRaw(k.public_key));
  const published = fromFile.length ? fromFile : given.length ? [] : TRUSTED_KEYS;
  // The post-quantum keys come from the same place as the Ed25519 ones: the file's, or the built-in list.
  // A key given with --key alone brings none, so a hybrid receipt then fails rather than half-verifying.
  const pqKeys = keysFile ? lists.pq_keys : given.length ? [] : TRUSTED_PQ_KEYS;
  // The policy: which suites this run accepts. The built-in list, and any named with --accept-suite.
  const acceptedSuites = [...ACCEPTED_SUITES];
  for (let x = flag('--accept-suite'); x !== null; x = flag('--accept-suite')) acceptedSuites.push(x);
  const referenceId = flag('--reference-id');
  const expectVerdict = flag('--expect-verdict');
  const account = flag('--account');
  const atText = flag('--at');
  const at = atText === null ? undefined : Date.parse(atText);
  if (at !== undefined && !Number.isFinite(at)) usage(2);
  if (!args.length) usage(2);

  // Every input is read before anything is checked, and the run stops if any of it is not receipts: nothing is skipped.
  const { files, problems: unread } = inputFiles(args);
  const receipts = [];
  for (const f of files) {
    let text;
    try {
      text = textOf(readFileSync(f));
    } catch (e) {
      unread.push(`${f}: ${readProblem(e)}`);
      continue;
    }
    let got;
    try {
      got = receiptsCounted(text);
    } catch (e) {
      unread.push(`${f}: not a receipt file (${e instanceof Unreadable ? e.message : 'not JSON'})`);
      continue;
    }
    if (got.skipped) unread.push(`${f}: ${got.skipped} item${got.skipped === 1 ? ' is' : 's are'} not a receipt`);
    else if (!got.receipts.length) unread.push(`${f}: holds no receipt`);
    else receipts.push(...got.receipts);
  }
  if (unread.length || !receipts.length) {
    for (const p of unread) console.error(p);
    console.error(unread.length ? `Nothing was checked: ${unread.length} input${unread.length === 1 ? '' : 's'} could not be read as receipts, and every input must be.` : 'Nothing was checked: no receipt was given.');
    process.exit(2);
  }
  const results = receipts.map((s) => checkReceipt(s, trusted, { referenceId, expectVerdict, at, published, pqKeys, account, acceptedSuites }));
  const chains = checkLinks(receipts);
  const actions = checkActionChains(receipts);
  const ok = results.length > 0 && results.every((r) => r.ok) && chains.every((c) => c.problems.length === 0) && actions.every((a) => a.ok);
  const onlyKnown = results.length > 0 && results.every((r) => r.ok || r.known_defect) && chains.every((c) => c.problems.length === 0) && actions.every((a) => a.ok);
  if (asJson) console.log(JSON.stringify({ ok, checked: { receipts: results.length, files: files.length }, receipts: results, chains, actions }, null, 2));
  else {
    for (const r of results) {
      console.log(`${r.ok ? 'OK  ' : r.known_defect ? 'KNOWN DEFECT' : 'FAIL'}  ${r.receipt_id ?? '(no id)'}  ${r.kind ?? ''}  ${r.verdict ?? ''}  ${r.issued_at ?? ''}`);
      if (r.ok && r.suite) console.log(`      signature suite ${r.suite}: every signature it requires is here and verifies`);
      if (r.ok) console.log(r.protection === 'hybrid' ? `      hybrid-signed: Ed25519 by key ${r.key_id} and ${r.also.map((a) => `${a.alg} by key ${a.key_id}`).join(' and ')}, both verify` : '      classical-only: Ed25519 alone, no post-quantum signature (as every receipt made before 2026-12-07 is)');
      if (r.ok) console.log(`      signed ${r.alg} by key ${r.key_id}${r.key ? ` (${r.key.status}, since ${r.key.since}${r.key.until ? `, until ${r.key.until}` : ''})` : ''}${r.states_its_key ? '' : '; the receipt predates stating its key inside the signature'}${r.not_understood.length ? `; also signed with ${r.not_understood.map((x) => x.alg).join(', ')}, which this script does not implement` : ''}; hashes match; chain entry ${r.seq}${r.related ? `; ${r.related} later entr${r.related === 1 ? 'y' : 'ies'} about it` : ''}${r.countersignatures.length ? `; countersigned by ${r.countersignatures.map((c) => c.key_id).join(', ')}` : ''}${r.reference_id !== null ? `; reference_id ${JSON.stringify(r.reference_id)}` : ''}${r.expires_at !== null ? `; good until ${r.expires_at}` : ''}`);
      if (r.ok) for (const f of r.facts) console.log(`      ${f}`);
      for (const p of r.problems) console.log(`      - ${p}`);
      if (r.known_defect) console.log(`      known defect, see erratum ${r.known_defect.erratum}. Its signatures verify and its place in the chain holds; its payload hash does not verify.`);
    }
    for (const c of chains) {
      if (c.entries > 1) console.log(`chain ${c.chain}: ${c.entries} entries (${c.first} to ${c.last}), ${c.links_ok} of ${c.links_checked} links hold${c.gaps ? `, ${c.gaps} gap${c.gaps === 1 ? '' : 's'} not given` : ''}`);
      for (const p of c.problems) console.log(`      - ${p}`);
    }
    for (const a of actions) {
      console.log(`action ${a.action}: ${a.ok ? 'one unbroken chain' : 'BROKEN'}: ${a.stages.join(' -> ')}`);
      for (const p of a.problems) console.log(`      - ${p}`);
    }
    console.log(`\nChecked ${results.length} receipt${results.length === 1 ? '' : 's'} from ${files.length} file${files.length === 1 ? '' : 's'}.`);
    console.log(ok ? '\nEverything given checks out. A receipt proves what was checked and what the engine answered. It does not prove the world matches.' : onlyKnown ? `\n${results.filter((r) => r.known_defect).length} of ${results.length} did not check out, each with a known defect: its payload hash does not verify. See https://www.xyntherium.com/docs/receipts#errata` : '\nSomething does not check out. Do not rely on the receipts marked FAIL.');
  }
  process.exit(ok ? 0 : 1);
}

const invoked = process.argv[1] && existsSync(process.argv[1]) ? pathToFileURL(realpathSync(process.argv[1])).href : null;
if (invoked && invoked === pathToFileURL(realpathSync(new URL(import.meta.url))).href) main(process.argv.slice(2));
