/**
 * The version of Verify's verification rules, prompts and default thresholds.
 *
 * Semver. Any change to a file listed in rules-manifest.json (the rule code,
 * the prompts, the default thresholds) needs a new version here AND an entry
 * in rules-changelog.json saying what changed, why, and what it did to the
 * held-out benchmark. tests/verify/rules-version.test.ts fails the build
 * otherwise.
 *
 *   major  a verdict can flip in a direction that releases more answers
 *   minor  a rule is added or tightened; verdicts can change
 *   patch  wording, reasons or provenance change; verdicts cannot
 *
 * The version is stamped on every ledger entry inside the hashed payload, so
 * an entry's rules version cannot be changed without breaking its hash.
 *
 * This file is deliberately NOT in the manifest: bumping the version must not
 * itself count as a rule change.
 */
export const RULES_VERSION = '13.3.1' as const;

/**
 * Two rule sets ship side by side as engine variants. 'live' is the released rules: 13.2.0, which
 * is 6.1.0 (4.0.0 plus the any-mode condition checks) plus the technical-text fixes of 2026-11-30
 * (7.0.0) and of 2026-12-01 (8.0.0: the aviation dev-3 false alarms, and the next rules' fragment
 * check; 9.0.0: the two leftovers the dev-3 re-run showed), and of 2026-12-02 (9.2.0: the token net,
 * after aviation set 3's av3-012; 10.0.0: long sources, after a design partner's cases V05 and
 * V07: a claim word for word in a source is linked to its passage, and a dropped exception is named;
 * 11.0.0: after his V05 rerun, a contradiction with no passage of its own no longer outranks the
 * passage that states the claim's values; 12.0.0: code confirms scope before any release, and the
 * passage that states a claim also answers an unquoted "not in the sources"; 12.2.0: what a claim found
 * word for word cuts off its own sentence is a dropped condition unless code can show it is separate;
 * 12.4.0: except where 12.2.0 let through what 12.0.0 stopped, a ", following …" after a standing rule
 * and an "and requires …" that shares the claim's subject; 13.0.0, after a partner's fast-mode evaluation: a list of
 * instructions is one claim per item with its shared lead-in, a requirement beside the claim's own is not a condition on
 * it, a labeled recommendation or disclaimer is out of scope, and evidence is named by source; 13.2.0: an answer whose claims were merged is not marked partial).
 * 'next' is the candidate behind the verify_rules_next flag: 13.3.1, which is 6.2.0 plus the same fixes (13.3.1 is 13.3.0
 * with comments changed only: a design partner is no longer named; no rule, threshold, prompt or verdict changed).
 * Results are stamped with the version of the variant that decided them. The engine's default
 * variant is DEFAULT_RULES_VARIANT (engine.ts); the hosted service follows the flag.
 */
export const RULES_VERSION_NEXT = RULES_VERSION;
export const RULES_VERSION_PREVIOUS = '13.2.0' as const;

/**
 * Version of the source-freshness reporting rules (the freshness track). Kept
 * apart from RULES_VERSION because freshness never changes a verdict: with the
 * freshness flag off a Verify response is byte-identical, version included.
 */
export const FRESHNESS_VERSION = '0.1.0' as const;

/** How the same rules were labeled before semver (ledger entries written before 1.0.0 carry this). */
export const RULES_VERSION_LEGACY_LABELS: Record<string, string> = { 'rules-2026-10-15': '1.0.0' };

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export function parseSemver(v: string): [number, number, number] | null {
  const m = SEMVER.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) throw new Error(`not semver: ${!pa ? a : b}`);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

/** A ledger entry's rules version in semver, whichever label it was written with. */
export function normalizeRulesVersion(label: string): string {
  return RULES_VERSION_LEGACY_LABELS[label] ?? label;
}
