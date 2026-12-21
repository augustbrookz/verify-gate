/**
 * Evidence ledger: an append-only, hash-chained record per account.
 *
 * Each entry commits to a payload (hashes of the question, answer and every
 * source, plus each claim's verdict, rule and span offsets — never the text
 * itself) and to the previous entry. Changing any past entry changes every
 * hash after it.
 *
 *   payload_hash = sha256(canonical_json(payload))
 *   entry_hash   = sha256(prev_hash_or_GENESIS + "|" + payload_hash + "|" + seq + "|" + request_id)
 *
 * Postgres computes entry_hash with the same formula when it appends
 * (append_verify_ledger), so a chain can be checked with either.
 *
 * Hash version 2 (hash_v = 2; hardening 2026-12-14): domain-separated, over the
 * RFC 8785 (JCS) bytes. Entries written before it keep version 1, unchanged.
 *
 *   payload_hash = sha256("xyntherium/ledger/payload/v2\n" + JCS(payload))
 *   entry_hash   = sha256("xyntherium/ledger/entry/v2\n" + prev_hash_or_GENESIS + "|" + payload_hash + "|" + seq + "|" + request_id)
 */
import type { ClaimResult, VersionInfo } from './contract';
import { canonicalJson, sha256Hex } from './hash';
import { jcs } from './jcs';
import { normalizeRulesVersion } from './rules-version';

export const GENESIS = 'GENESIS';

export interface LedgerPayload {
  schema_version: string;
  request_id: string;
  created_at: string;
  question_hash: string;
  answer_hash: string;
  sources: { id: string; hash: string }[];
  release_recommendation: string;
  overall_status: string;
  /** Semver of the rules that produced the verdicts. Inside the hashed payload, so it cannot change without breaking the chain. */
  rules_version: string;
  claims: {
    index: number;
    claim_hash: string;
    verdict: string;
    failure_reason: string | null;
    rule_id: string;
    resolved_by: string;
    spans: { source_id: string; start: number; end: number; source_hash: string; role: string }[];
  }[];
  versions: VersionInfo;
}

export function buildLedgerPayload(input: {
  schema_version: string;
  request_id: string;
  created_at: string;
  question: string;
  answer: string;
  sources: { id: string; hash: string }[];
  release_recommendation: string;
  overall_status: string;
  claims: ClaimResult[];
  versions: VersionInfo;
}): LedgerPayload {
  return {
    schema_version: input.schema_version,
    request_id: input.request_id,
    created_at: input.created_at,
    question_hash: sha256Hex(input.question),
    answer_hash: sha256Hex(input.answer),
    sources: input.sources.map((s) => ({ id: s.id, hash: s.hash })),
    release_recommendation: input.release_recommendation,
    overall_status: input.overall_status,
    rules_version: normalizeRulesVersion(input.versions.rules),
    claims: input.claims.map((c) => ({
      index: c.index,
      claim_hash: sha256Hex(c.text),
      verdict: c.verdict,
      failure_reason: c.failure_reason,
      rule_id: c.provenance.rule_id,
      resolved_by: c.resolved_by,
      spans: c.provenance.spans.map((s) => ({ source_id: s.source_id, start: s.start, end: s.end, source_hash: s.source_hash, role: s.role })),
    })),
    versions: input.versions,
  };
}

export function payloadHash(payload: unknown): string {
  return sha256Hex(canonicalJson(payload));
}

export function entryHash(prevHash: string | null, payloadHashHex: string, seq: number, requestId: string): string {
  return sha256Hex(`${prevHash ?? GENESIS}|${payloadHashHex}|${seq}|${requestId}`);
}

/** The ledger hash versions: 1 (no domain tag, the ledger's canonical JSON) and 2 (domain-separated, RFC 8785). */
export type LedgerHashVersion = 1 | 2;
/** The domain tags of hash version 2. Each ends in a newline, which no payload text or entry string contains first. */
export const LEDGER_DOMAIN_V2 = Object.freeze({ payload: 'xyntherium/ledger/payload/v2\n', entry: 'xyntherium/ledger/entry/v2\n' });

/** The exact text a version-2 entry stores and hashes: the payload's RFC 8785 form. */
export const ledgerTextV2 = (payload: unknown): string => jcs(payload);

/** The payload hash of exact text, under a hash version (v1: the bare SHA-256 of the text). */
export function payloadHashOfText(text: string, v: LedgerHashVersion): string {
  return sha256Hex(v === 2 ? LEDGER_DOMAIN_V2.payload + text : text);
}

/** The payload hash of a payload, under a hash version. */
export function payloadHashV(payload: unknown, v: LedgerHashVersion): string {
  return v === 2 ? payloadHashOfText(jcs(payload), 2) : payloadHash(payload);
}

/** The entry hash under a hash version. */
export function entryHashV(prevHash: string | null, payloadHashHex: string, seq: number, requestId: string, v: LedgerHashVersion): string {
  return v === 2 ? sha256Hex(`${LEDGER_DOMAIN_V2.entry}${prevHash ?? GENESIS}|${payloadHashHex}|${seq}|${requestId}`) : entryHash(prevHash, payloadHashHex, seq, requestId);
}

/** A stored hash version, read strictly: absent or 1 is version 1; 2 is version 2; anything else is unreadable (null). */
export function ledgerHashVersion(x: unknown): LedgerHashVersion | null {
  if (x === undefined || x === null || x === 1) return 1;
  return x === 2 ? 2 : null;
}

export interface LedgerEntry {
  seq: number;
  request_id: string;
  payload: unknown;
  payload_hash: string;
  prev_hash: string | null;
  entry_hash: string;
  /** The hash version (absent: 1). */
  hash_v?: number | null;
  /** Set when retention removed the entry's content (payload null); its hashes are kept and still chain. */
  redacted_at?: string | null;
}

export interface ChainCheck {
  ok: boolean;
  checked: number;
  problems: string[];
  /** Entries whose content was removed under retention: checked by their entry hash, their payload not checkable. */
  redacted?: number;
}

/**
 * Verify a contiguous run of entries (ascending seq). The first entry's
 * prev_hash is taken on trust when it is not GENESIS: retention may have
 * removed older entries.
 */
export function verifyChain(entries: LedgerEntry[]): ChainCheck {
  const problems: string[] = [];
  let prev: LedgerEntry | null = null;
  let redacted = 0;
  for (const e of entries) {
    const v = ledgerHashVersion(e.hash_v);
    if (v === null) {
      problems.push(`seq ${e.seq}: unknown hash version`);
      prev = e;
      continue;
    }
    // A redacted entry (retention removed its content) is checked by its entry hash alone: that hash covers the payload
    // hash, never the payload itself, so the chain still holds over it.
    if (e.payload === null && typeof e.redacted_at === 'string') redacted++;
    else if (payloadHashV(e.payload, v) !== e.payload_hash) problems.push(`seq ${e.seq}: payload_hash does not match payload`);
    const eh = entryHashV(e.prev_hash, e.payload_hash, e.seq, e.request_id, v);
    if (eh !== e.entry_hash) problems.push(`seq ${e.seq}: entry_hash does not match its fields`);
    if (prev) {
      if (e.seq !== prev.seq + 1) problems.push(`seq ${e.seq}: gap after ${prev.seq}`);
      if (e.prev_hash !== prev.entry_hash) problems.push(`seq ${e.seq}: prev_hash does not link to seq ${prev.seq}`);
    } else if (e.seq === 1 && e.prev_hash !== null && e.prev_hash !== GENESIS) {
      problems.push('seq 1: prev_hash must be GENESIS');
    }
    prev = e;
  }
  // `redacted` only when there is one, so a chain with none reads exactly as before.
  return { ok: problems.length === 0, checked: entries.length, problems, ...(redacted ? { redacted } : {}) };
}
