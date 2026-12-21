/**
 * Close candidates (rules-next): the source sentences that share a claim's numbers, dates and
 * key terms. A model that answers "unsupported" without quoting anything may have missed a
 * paraphrase ("You can get a refund" for "Refunds are available"); when such a sentence exists
 * the engine shows the model that sentence alone and asks again (the entailment step), and code
 * then verifies whatever it quotes exactly as it verifies any model quote. A candidate never
 * supports anything by itself: it only decides what the model is shown, and what is reported
 * (with the passage) when no model confirms it.
 */
import type { HashedSource } from './rules';
import { compareDates, compareQuantities, extractDates, extractQuantities } from './numbers';
import { splitSentences } from './sentences';
import { contentStems, coverage } from './text';

export interface CloseCandidate {
  source: HashedSource;
  start: number;
  end: number;
  text: string;
  /** Share of the claim's content stems the sentence carries, 0..1. */
  coverage: number;
}

/** With values (numbers or dates), every one must be in the sentence and 70% of the claim's content words. */
export const CANDIDATE_MIN_COVERAGE_WITH_VALUES = 0.7;
/** Without values, 85% of the claim's content words (the 4.0.0 closeness line). */
export const CANDIDATE_MIN_COVERAGE = 0.85;

function stripMarkers(claim: string): string {
  return claim.replace(/\s*\[[^\]]*\]/g, '').trim();
}

/** Does `sentence` state every number and date the claim states (same value, same dimension)? */
function valuesPresent(claim: string, sentence: string): { all: boolean; count: number } {
  const cDates = extractDates(claim);
  const cQty = extractQuantities(claim, cDates).filter((q) => q.bound !== 'range_high');
  const sDates = extractDates(sentence);
  const sQty = extractQuantities(sentence, sDates);
  for (const q of cQty) if (!sQty.some((s) => compareQuantities(q, s) === 'equal')) return { all: false, count: cQty.length + cDates.length };
  for (const d of cDates) if (!sDates.some((s) => { const c = compareDates(d, s); return c === 'equal' || c === 'claim_less_precise'; })) return { all: false, count: cQty.length + cDates.length };
  return { all: true, count: cQty.length + cDates.length };
}

export function closeCandidates(claimRaw: string, sources: HashedSource[], limit = 2): CloseCandidate[] {
  const claim = stripMarkers(claimRaw);
  const stems = contentStems(claim);
  if (stems.length < 2) return [];
  const out: CloseCandidate[] = [];
  for (const s of sources) {
    for (const r of splitSentences(s.text)) {
      if (r.text.split(/\s+/).length < 4) continue;
      const cov = coverage(stems, r.text);
      if (cov < CANDIDATE_MIN_COVERAGE_WITH_VALUES) continue;
      const v = valuesPresent(claim, r.text);
      if (!v.all) continue;
      if (v.count === 0 && cov < CANDIDATE_MIN_COVERAGE) continue;
      out.push({ source: s, start: r.start, end: r.end, text: r.text, coverage: cov });
    }
  }
  return out.sort((a, b) => b.coverage - a.coverage || a.text.length - b.text.length).slice(0, limit);
}
