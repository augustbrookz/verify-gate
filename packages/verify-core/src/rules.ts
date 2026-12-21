/**
 * The verdict rules. Every verdict Verify returns is produced here, with the
 * id of the rule that produced it.
 *
 *   supported     a code-verified span supports the claim AND every material
 *                 qualifier is preserved by the source context
 *   contradicted  a code-verified span conflicts with the claim (number, date,
 *                 entity, negation, condition)
 *   unsupported   no adequate support, INCLUDING support that only exists once
 *                 a material qualifier is dropped (failure_reason qualifier_loss)
 *   unverifiable  the passages cannot resolve the claim under these rules
 *
 * Code-only rules run first (decideByCode). A model's adjudication is then a
 * PROPOSAL (decideWithModel): its quotes must be located in the source by
 * spans.ts, its qualifiers are compared by qualifiers.ts, its arithmetic is
 * recomputed by checks.ts. A model can never produce "supported" without a
 * located span, and model agreement is never itself a verdict.
 */
import type {
  DeterministicCheck,
  FailureReason,
  Provenance,
  QualifierRow,
  QualifierType,
  ResolvedBy,
  SourceInput,
  Span,
  Verdict,
} from './contract';
import { claimArithmetic, claimComputation, dateMath, governingSource, recomputeArithmetic, sourceRecency, type Operation } from './checks';
import { EXTERNAL_COMPARATIVE, EXTERNAL_COMPARATIVE_NEXT, isAdvisory, OUT_OF_SCOPE } from './claims';
import { sha256Hex } from './hash';
import { compareDates, compareQuantities, extractDates, extractQuantities, lookalikeCodes, ownDocumentNumbers, readOwnDocumentNumbers } from './numbers';
import { compareQualifiers, extractQualifiers, isUniversalPhrase, isVacuousQualifier, polarityCount, type ProposedQualifier, type QualifierComparison } from './qualifiers';
import { clauseContext, sentenceAround, splitClauses, splitSentences } from './sentences';
import { normalize } from './normalize';
import { rulesNext } from './profile';
import { REQUIREMENT_ID_SOURCE, requirementAt, requirementIds, sourceLocator } from './locators';
import { locateQuote } from './spans';
import { templateMatches } from './templates';
import { contentStems, coverage, stem, STOPWORDS, words } from './text';

export interface HashedSource extends SourceInput {
  hash: string;
}

export function hashSources(sources: SourceInput[]): HashedSource[] {
  return sources.map((s) => ({ ...s, hash: sha256Hex(s.text) }));
}

export interface Decision {
  verdict: Verdict;
  failure_reason: FailureReason | null;
  rule_id: string;
  resolved_by: ResolvedBy;
  spans: Span[];
  context: Provenance['context'];
  qualifiers: QualifierRow[];
  checks: DeterministicCheck[];
  discarded_quotes: number;
  /** Internal score used for calibration binning. Not a probability. */
  internal_score: number;
  /** Set when a stronger adjudicator should look before this is final. */
  escalate?: string;
}

export type Tier = 'fast' | 'strong';

export interface Adjudication {
  verdict: Verdict;
  reason: string;
  evidence: { source_id: string; quote: string; role: 'supports' | 'conflicts' | 'qualifies' }[];
  source_qualifiers: { type: QualifierType; text: string; source_id: string }[];
  conflict_type: 'none' | 'number' | 'date' | 'entity' | 'negation' | 'condition' | 'scope' | 'superseded';
  unverifiable_reason: 'none' | 'comparative' | 'out_of_scope' | 'conflicting_sources' | 'other';
  arithmetic: { operation: Operation; operands: number[]; result: number } | null;
}

function stripMarkers(claim: string): string {
  return claim.replace(/\s*\[[^\]]*\]/g, '').trim();
}

export function asSpan(source: HashedSource, start: number, end: number, role: Span['role'], match: Span['match_type'] = 'exact', distance = 0): Span {
  return { source_id: source.id, start, end, quote: source.text.slice(start, end), match_type: match, edit_distance: distance, role, source_hash: source.hash };
}

function contextOf(source: HashedSource, span: { start: number; end: number }) {
  const c = clauseContext(source.text, span.start, span.end);
  return { source_id: source.id, start: c.start, end: c.end, text: c.text };
}

const VALUE_TYPES = new Set<QualifierType>(['quantity', 'date']);
/** Words that say a figure in the claim is computed from others (see finishSupport). */
const closeTo = (a: number, b: number) => Math.abs(a - b) <= Math.max(0.01, Math.abs(b) * 0.005);
const DERIVATION_CUE = /\b(?:total|totals|totaling|totalling|combined|altogether|in all|sum|difference|more|fewer|less|so|therefore|which (?:brings|makes|means|comes)|works out|comes to|adds up)\b/i;

function isValueRow(r: QualifierRow): boolean {
  return VALUE_TYPES.has(r.type) || (r.type === 'scope' && /bound|rate/.test(r.note)) || /value inside/.test(r.note);
}

// ---------------------------------------------------------------------------
// Code facts: everything code can establish about a claim before any model.
// ---------------------------------------------------------------------------

export interface CodeFacts {
  /**
   * The claim word for word in a source. With `leadIn`, it is the claim after an attribution the
   * answer opens with ("According to LR-0350, …"); `core` is the part found (10.0.0).
   */
  whole: { source: HashedSource; start: number; end: number; match: Span['match_type']; distance: number; leadIn?: string; core?: string } | null;
  templateConflicts: Array<{ source: HashedSource; start: number; end: number; kind: 'number' | 'date' | 'negation' | 'modality'; detail: string; claim_text?: string; source_text?: string }>;
  templateSupports: Array<{ source: HashedSource; start: number; end: number }>;
  arithmetic: DeterministicCheck | null;
  comparative: boolean;
  outOfScope: boolean;
  /** Best clause coverage of the claim's content words, 0..1. */
  bestCoverage: number;
}

// ---------------------------------------------------------------------------
// Lead-ins (10.0.0, the owner's long-source brief of 2026-12-02, V05): an answer sentence that opens with
// an attribution and then states a source sentence word for word ("According to LR-0350, the
// subtitle exporter shall …", "Per the SRS, …", "LR-0350: …", "The specification states that …")
// is that source sentence. Before, code looked for the whole sentence, lead-in included, found
// nothing, and left it to a model, whose contradiction it could not quote became an "unverified
// contradiction". The lead-in must hold: one that names a requirement or section the sources carry
// must name the one the sentence is (on the same line, before it); otherwise it must name the
// document itself (the specification, the SRS, the policy, a source's title). Anything else
// ("According to the CEO, …") is not stripped.
// ---------------------------------------------------------------------------

const LEAD_INS: RegExp[] = [
  /^(?:according to|per|as (?:stated|specified|required|described|set out) (?:in|by)|as per|under|in)\s+([^,]{1,80}),\s+([\s\S]+)$/i,
  /^((?:the\s+)?[^,]{1,60}?)\s+(?:states|says|requires|specifies|provides|reads)(?:\s+that|:)\s+([\s\S]+)$/i,
  /^([A-Z][A-Z0-9]{0,7}-\d{1,6}(?:\.\d+)*)\s*[:\u2013\u2014-]\s+([\s\S]+)$/,
];
const LEAD_IN_ID = /\b[A-Z][A-Z0-9]{0,7}-\d{1,6}(?:\.\d+)*\b|\b(?:section|clause|requirement|§)\s*\d+(?:\.\d+)*\b/i;
const DOC_NOUN = /^(?:the\s+|this\s+|our\s+)?(?:(?:software\s+)?requirements?(?:\s+(?:document|specification|spec))?|spec(?:ification)?|srs|document|documentation|source|sources|policy|contract|manual|standard|guide|terms|agreement|handbook|faq)$/i;
const LEAD_IN_MIN_WORDS = 6;

function leadInHolds(named: string, source: HashedSource, start: number): boolean {
  const id = named.match(LEAD_IN_ID)?.[0];
  if (id) {
    // The named requirement or section is the one this sentence is: on its line, before it.
    const lineStart = source.text.lastIndexOf('\n', start - 1) + 1;
    const before = source.text.slice(Math.max(lineStart, start - 120), start).toLowerCase();
    return before.includes(id.toLowerCase()) || (/^(?:section|clause|requirement|§)/i.test(id) && before.includes(id.replace(/^\D+/, '')));
  }
  const n = normalize(named).toLowerCase().trim();
  if (DOC_NOUN.test(n)) return true;
  const title = normalize(source.title ?? '').toLowerCase();
  return n.length >= 3 && (n === source.id.toLowerCase() || (title.length > 0 && (title.includes(n.replace(/^the\s+/, '')) || n.includes(title))));
}

/** The claim after a lead-in that holds, located word for word in a source; null when there is none. */
export function leadInMatch(claim: string, sources: HashedSource[]): CodeFacts['whole'] {
  for (const re of LEAD_INS) {
    const m = claim.match(re);
    if (!m) continue;
    const named = m[1].trim();
    const core = m[2].trim().replace(/[.!]+$/, '');
    if (core.split(/\s+/).length < LEAD_IN_MIN_WORDS) continue;
    for (const s of sources) {
      const r = locateWhole(s.text, core);
      if (r.ok && r.span.match_type !== 'punctuation_tolerant' && leadInHolds(named, s, r.span.start)) {
        return { source: s, start: r.span.start, end: r.span.end, match: r.span.match_type, distance: r.span.edit_distance, leadIn: claim.slice(0, claim.length - m[2].length).trim(), core };
      }
    }
  }
  return null;
}

const WORD_CHAR = /[\p{L}\p{N}]/u;

/**
 * The claim word for word in a source, on word boundaries (10.0.0): "… revision 1" is not found
 * inside "… revision 17", and "limit 5" not inside "limit 50". The search moves past a match that
 * starts or ends inside a word or a number; a normalized or punctuation-tolerant match that does
 * is not taken.
 */
export function locateWhole(text: string, quote: string): ReturnType<typeof locateQuote> {
  const r = locateQuote(text, quote);
  if (!r.ok) return r;
  const bounded = (start: number, end: number) => !(WORD_CHAR.test(text[end] ?? '') && WORD_CHAR.test(text[end - 1] ?? '')) && !(WORD_CHAR.test(text[start - 1] ?? '') && WORD_CHAR.test(text[start] ?? ''));
  if (bounded(r.span.start, r.span.end)) return r;
  if (r.span.match_type !== 'exact') return { ok: false, reason: 'not_found' };
  for (let at = text.indexOf(r.span.quote, r.span.start + 1); at >= 0; at = text.indexOf(r.span.quote, at + 1)) {
    if (bounded(at, at + r.span.quote.length)) return { ok: true, span: { ...r.span, start: at, end: at + r.span.quote.length } };
  }
  return { ok: false, reason: 'not_found' };
}

/**
 * Every content word of the claim must be in the passage. Short of that, the word the claim adds may
 * be the one that decides it ("… for 45 days under Plan A" against the passage for Plan B), so code
 * reads nothing from a near match.
 */
const VALUE_SUPPORT_MIN_COVERAGE = 1;
/**
 * And the other way round: the passage must say little the claim does not. A passage that restricts
 * what the claim states ("Employees IN THE SALES AND CUSTOMER SUCCESS DEPARTMENTS receive a monthly
 * mobile phone stipend of $60", against a claim about employees) does not state the claim: dropping
 * that phrase is the generalization Verify exists to catch. The claim's own requirement id and the
 * modal verb are not counted, so "FR-089: The default shall be -14 LUFS" is stated by "The default is
 * -14 LUFS".
 */
const VALUE_SUPPORT_MIN_REVERSE = 1;
/** A claim this short says too little for code to match it to a passage on content words alone. */
const VALUE_SUPPORT_MIN_STEMS = 3;

const IDENTIFIER = new RegExp(`${REQUIREMENT_ID_SOURCE}|\\b[A-Z]{2,6}-\\d{1,5}(?:\\.\\d{1,3})?\\b`, 'g');

/** A requirement or document id with its digits hidden, offsets unchanged ("FR-089:" → "XXXXXX:"). */
function maskIdentifiers(text: string): string {
  return text.replace(IDENTIFIER, (m) => 'X'.repeat(m.length));
}

export interface ValueSupport {
  source: HashedSource;
  start: number;
  end: number;
  /** How much of the claim's content the passage carries, 0 to 1. */
  coverage: number;
  /** True when the passage states only part of the claim's sentence: never released as supported. */
  partial: boolean;
}

/**
 * The passage that states this claim's values word for word, when there is one (10.1.0, the owner's
 * brief of 2026-12-02 after a design partner's V05 rerun).
 *
 * R-VERBATIM reads a claim that IS a source sentence. This reads a claim that STATES one: the answer
 * puts the value in its own sentence ("The default target is -14 LUFS.", "The app normalizes to -14
 * LUFS by default."), so no sentence matches word for word, yet one passage carries every value the
 * claim states and nearly all of its content words. That is evidence a reader can check, and code can
 * check it too, so an unverified contradiction must not outrank it.
 *
 * Strict on purpose:
 *   - every quantity and date in the claim must appear in the one passage, equal by value and unit
 *     (compareQuantities), and the claim must state at least one;
 *   - the passage must carry at least VALUE_SUPPORT_MIN_COVERAGE of the claim's content words, so a
 *     near twin about another subject ("For archival masters …") does not match;
 *   - a claim with a negation the passage lacks, or the reverse, is never read as supported here;
 *   - the passage with the most of the claim's content words wins, so the claim's own requirement is
 *     preferred to a sentence that merely repeats the number.
 *
 * It only ever says "this passage states the claim's values". Dropped conditions, qualifier loss and
 * every other check still run on it, and no verdict is reached here.
 */
export function valueVerbatimSupport(claimRaw: string, sources: HashedSource[]): ValueSupport | null {
  const claim = stripMarkers(claimRaw);
  // A claim of several sentences is supported only if each sentence that states a value has a passage
  // of its own. Never one window over several passages: a window that holds two requirements would
  // read a value from the neighbour's sentence (the near-twin trap of 10.0.0).
  const parts = splitSentences(claim).filter((x) => x.text.trim().length > 0);
  if (parts.length > 1) {
    let best: ValueSupport | null = null;
    for (const part of parts) {
      const dated = extractDates(part.text);
      if (!extractQuantities(part.text, dated).length && !dated.length) continue;
      const one = valueVerbatimSupport(part.text, sources);
      if (!one) return null;
      if (!best || one.coverage > best.coverage) best = one;
      if (one.partial) best = { ...best, partial: true };
    }
    return best;
  }
  const direct = passageStating(claim, sources);
  if (direct) return direct;
  // An answer that states the passage and then adds to it ("… is -14 LUFS, which matches the platform
  // guidance") is still stating it. The clause that carries the value is matched on its own; whatever
  // the claim adds beyond the passage is then unsupported detail, decided by the checks as always.
  const clauses = [
    ...splitClauses({ start: 0, end: claim.length, text: claim }).map((c) => c.text),
    // Also the parts a comma or dash sets off, which splitClauses keeps together (", which matches
    // the platform guidance"): the part that carries the value is what the passage has to state.
    ...claim.split(/,\s+(?:which|who|that|and|but|so|as|where|while)\b|\s+[-–—]\s+/i),
  ]
    .map((c) => c.trim().replace(/[.,;:]+$/, ''))
    .filter((t) => t.length > 0 && t !== claim.trim().replace(/[.,;:]+$/, '') && contentStems(t).length >= VALUE_SUPPORT_MIN_STEMS);
  let best: ValueSupport | null = null;
  for (const c of clauses) {
    const hit = passageStating(c, sources);
    if (hit && (!best || hit.coverage > best.coverage)) best = { ...hit, partial: true };
  }
  return best;
}

/** One passage that states this text's values, with its content words; the core of valueVerbatimSupport. */
function passageStating(claim: string, sources: HashedSource[]): ValueSupport | null {
  const stems = valueStems(claim);
  if (stems.length < VALUE_SUPPORT_MIN_STEMS) return null;
  const dates = extractDates(claim);
  const quantities = extractQuantities(claim, dates);
  if (!quantities.length && !dates.length) return null;
  const negated = polarityCount(claim) % 2;
  let best: ValueSupport | null = null;
  for (const source of sources) {
    for (const sent of splitSentences(source.text)) {
      const text = sent.text;
      // Cheap reject first: the passage must carry the claim's content words.
      const cov = coverage(stems, valueStems(text));
      if (cov < VALUE_SUPPORT_MIN_COVERAGE || (best && cov <= best.coverage)) continue;
      // Every value the claim states, stated here too, equal by value and unit.
      const sentDates = extractDates(text);
      const sentQuantities = extractQuantities(text, sentDates);
      if (!quantities.every((q) => sentQuantities.some((o) => compareQuantities(q, o) === 'equal'))) continue;
      if (!dates.every((d) => sentDates.some((o) => compareDates(d, o) === 'equal'))) continue;
      // A passage that offers several values of the same kind is a list or a range ("-14 LUFS
      // (default), -23 LUFS, or off", "between -24 and -9"): code cannot tell which one the claim's
      // sentence is about, so it reads no support from it. A requirement's own id ("FR-089:") is not
      // one of its values, so it is masked out before the values are counted.
      const offered = extractQuantities(maskIdentifiers(text), sentDates);
      if (quantities.some((q) => offered.filter((o) => o.dimension === q.dimension).length > 1)) continue;
      if (dates.length && sentDates.length > dates.length) continue;
      // A negation on one side only is a difference, not support.
      if (polarityCount(text) % 2 !== negated) continue;
      // And the passage must not narrow what the claim says: every content word of the passage, apart
      // from its own identifier, is in the claim too.
      if (coverage(valueStems(maskIdentifiers(text).replace(/X+/g, ' ')), stems) < VALUE_SUPPORT_MIN_REVERSE) continue;
      // A newer passage elsewhere may replace this one in other words: code cannot tell (the same
      // guard the verbatim rule uses), so it reads no support here.
      if (supersededRisk(claim, sources, source)) continue;
      best = { source, start: sent.start, end: sent.end, coverage: cov, partial: false };
    }
  }
  return best;
}

/**
 * Content stems with a trailing "e" taken off the long ones, for this rule only. The suffix stemmer
 * reads "deletes" as "delet" and "delete" as "delete", so a passage writing "shall delete" and a
 * claim writing "deletes" miss each other on one letter. Both sides are folded the same way, so only
 * pairs matter; short stems are left alone, so "plan" is never read as "plane". (A stemmer that
 * strips "es" correctly would be a better fix, and would move coverage everywhere: backlog
 * ST-001-es-suffix.)
 */
const fold = (s: string): string => (s.length >= 6 && s.endsWith('e') ? s.slice(0, -1) : s);

function valueStems(text: string): string[] {
  return contentStems(text).map(fold);
}

/**
 * Words that open a phrase restricting WHO or WHAT a sentence is about: "Employees IN the Sales
 * department", "Customers WITH an Enterprise contract", "Employees BASED IN the Dublin office",
 * "airplanes EQUIPPED WITH part number …". A phrase of this kind, sitting between a sentence's subject
 * and its verb, is the subject's restriction, not a detail that can be left out.
 */
const RESTRICTIVE_OPENER =
  /^(?:in|on|with|without|under|over|within|from|outside|inside|among|between|during|above|below|who|whose|whom|that|which|based|located|situated|registered|enrolled|licensed|certificated|holding|using|operating|equipped|having|covered|subject|eligible|classified|assigned|designated|identified|listed|described|serving|employed|residing|domiciled|incorporated|established|approved|authorized|qualified|selected|affected)$/i;

/**
 * Whether the passage a model cited as support NARROWS the claim: the claim is that passage with a
 * phrase restricting its subject taken OUT ("Employees IN THE SALES AND CUSTOMER SUCCESS DEPARTMENTS
 * receive a monthly mobile phone stipend of $60", cited as support for a claim about employees).
 * Dropping such a phrase is the generalization Verify exists to catch, and until 12.0.0 no code rule
 * caught it on the model-supported path: the qualifier engine reads an entity the source names and the
 * claim does not as harmless, because a passage mentions many entities.
 *
 * The signal is exact, and deliberately narrow:
 *
 *   - every content word of the claim is in the passage, in the same order (so this is the same
 *     sentence, not a paraphrase and not another sentence about the same thing);
 *   - the passage's extra words form ONE run, not several, and that run opens with a restrictive word;
 *   - the run sits inside the claim, not at its end: at least one claim word before it and two after.
 *     A claim that simply stops early ("The AD requires replacing the fitting", from a sentence that
 *     goes on to name the airplanes) is a shorter claim, not a wider one, and an extractor produces
 *     those by the dozen.
 *
 * Numbers are not counted on either side: compareQualifiers settles every value, and reads "ten days"
 * and "10 days" as one period where a word test would not.
 *
 * Returns the words the claim leaves out, or null.
 */
export function narrowingWords(claim: string, passage: string): string[] | null {
  const tokens = (t: string) =>
    words(maskIdentifiers(t).replace(/X+/g, ' ')).map((w) => ({ raw: w, stem: fold(stem(w)), content: !STOPWORDS.has(w) && w.length > 1 && !/^\d/.test(w) }));
  const theirs = tokens(passage);
  const mine = tokens(claim);
  const theirContent = theirs.map((t, i) => ({ ...t, i })).filter((t) => t.content);
  const myContent = mine.filter((t) => t.content);
  if (myContent.length < 3 || theirContent.length <= myContent.length) return null;
  // Align the claim's content words onto the passage's, in order; every one must be found.
  const at: number[] = [];
  let j = 0;
  for (const w of myContent) {
    while (j < theirContent.length && theirContent[j].stem !== w.stem) j++;
    if (j >= theirContent.length) return null;
    at.push(j++);
  }
  // The runs of the passage's own content words that the claim skips over.
  const gaps: { after: number; from: number; to: number }[] = [];
  for (let i = 1; i < at.length; i++) {
    if (at[i] > at[i - 1] + 1) gaps.push({ after: i - 1, from: at[i - 1], to: at[i] });
  }
  if (gaps.length !== 1) return null;
  const gap = gaps[0];
  // Inside the claim, not at its end: a claim that simply stops early is a shorter claim, not a wider
  // one, and an extractor produces those by the dozen. A restriction of the subject sits right after
  // it, so the run may follow the claim's very first word.
  if (at.length - gap.after - 1 < 2) return null;
  // The passage's own words in that run, stopwords included, so the restrictive opener is visible.
  const raw = theirs.slice(theirContent[gap.from].i + 1, theirContent[gap.to].i);
  // Only the words the claim does not have in that same place can open a restriction. The claim keeps
  // its own stopwords around the gap ("a relay USED in the system" against "a relay in the system"),
  // and reading one of those as the opener turns every inserted participle into a narrowing.
  const theirRun = raw.map((t) => t.raw);
  const myRun = mine.slice(mine.indexOf(myContent[gap.after]) + 1, mine.indexOf(myContent[gap.after + 1])).map((t) => t.raw);
  const extra: string[] = [];
  let k = 0;
  for (const w of theirRun) {
    if (k < myRun.length && myRun[k] === w) k++;
    else extra.push(w);
  }
  if (!extra.slice(0, 2).some((w) => RESTRICTIVE_OPENER.test(w))) return null;
  return raw.filter((t) => t.content).map((t) => t.raw);
}

export function codeFacts(claimRaw: string, sources: HashedSource[]): CodeFacts {
  const claim = stripMarkers(claimRaw);
  const bare = claim.replace(/[.!]+$/, '');
  let whole: CodeFacts['whole'] = null;
  for (const s of sources) {
    const r = locateWhole(s.text, bare);
    if (r.ok) {
      whole = { source: s, start: r.span.start, end: r.span.end, match: r.span.match_type, distance: r.span.edit_distance };
      break;
    }
  }
  whole ??= leadInMatch(claim, sources);
  const templateConflicts: CodeFacts['templateConflicts'] = [];
  const templateSupports: CodeFacts['templateSupports'] = [];
  for (const m of templateMatches(claim, sources)) {
    const source = sources.find((s) => s.id === m.source_id)!;
    // A modal difference code does not decide is neither support nor a conflict.
    if (m.conflicts.length === 0 && !m.modal_mismatch) templateSupports.push({ source, start: m.start, end: m.end });
    for (const c of m.conflicts) templateConflicts.push({ source, start: c.start, end: c.end, kind: c.kind, detail: c.detail, claim_text: c.claim_text, source_text: c.source_text });
  }
  // A value or negation conflict outranks a modality one on the same claim.
  templateConflicts.sort((a, b) => Number(a.kind === 'modality') - Number(b.kind === 'modality'));
  const allText = sources.map((s) => s.text).join('\n').toLowerCase();
  const comp = claim.match(EXTERNAL_COMPARATIVE) ?? (rulesNext() ? claim.match(EXTERNAL_COMPARATIVE_NEXT) : null);
  const oos = claim.match(OUT_OF_SCOPE);
  const stems = contentStems(claim);
  let bestCoverage = 0;
  for (const s of sources) {
    for (const piece of s.text.split(/(?<=[.!?;])\s+/)) {
      bestCoverage = Math.max(bestCoverage, coverage(stems, piece));
    }
  }
  return {
    whole,
    templateConflicts,
    templateSupports,
    arithmetic: claimArithmetic(claim),
    comparative: !!comp && !allText.includes(comp[0].toLowerCase()),
    outOfScope: !!oos && !allText.includes(oos[0].toLowerCase()),
    bestCoverage,
  };
}

// ---------------------------------------------------------------------------
// Code-only decisions
// ---------------------------------------------------------------------------

// A continuation straight after the span ("... customers in Canada").
const QUALIFIER_LEAD =
  /^\s*(?:in|for|on|only|if|when|whenever|unless|provided|providing|except|excluding|until|after|before|within|during|between|from|by|as long as|so long as|subject to|while|where|once|without|with|starting|beginning|effective|through|up to|at least|no later than|not later than|in no event later than|no earlier than|not earlier than|prior to|following|in any event|per)\b/i;
// After a comma only conditions and exceptions qualify; ", after which ..." or
// ", which ..." usually starts a separate statement.
const COMMA_QUALIFIER_LEAD =
  /^\s*[,;]\s*(?:provided|providing|unless|except|excluding|only|as long as|so long as|subject to|if|but only|on condition)\b/i;
// A deadline or time window after a comma limits the clause too ("…, as applicable, within 2 billing cycles"),
// but only when it names a time: ", before which …" or ", by the way" do not.
const COMMA_TIME_LEAD = /^\s*[,;]\s*(?:within|no later than|not later than|in no event later than|no earlier than|not earlier than|prior to|before|until|by)\b/i;
const TEMPORAL_WORD =
  /\d|\b(?:days?|weeks?|months?|years?|hours?|minutes?|business|calendar|billing cycles?|date|time|deadline|period|january|february|march|april|may|june|july|august|september|october|november|december)\b/i;
const NON_QUALIFIER_STEMS = new Set(['available', 'to', 'eligible', 'apply', 'applies', 'only', 'for', 'in', 'on', 'with', 'who', 'that']);
/**
 * A restriction stated as its own sentence, or as list items, straight after the sentence that
 * supports a claim (rules 6.1.0 / 6.2.0, a design partner's review): "This applies only to plans
 * bought directly from us.", "Basic Economy fares are not eligible.", "Proof of enrollment is
 * required each year.", "- Final-sale items are excluded." A claim that repeats the supported
 * sentence and states none of it has dropped a condition, in every mode: extractQualifiers reads
 * phrases, not sentences, so neither the verbatim rule nor a model's citation saw these.
 *
 * What attaches, when it comes next in the same paragraph: a restriction that refers back ("this
 * applies only to", "the offer is limited to") or leads with "only / except / unless"; an
 * exclusion naming its own group ("Basic Economy fares are not eligible", "- Final-sale items are
 * excluded"), unless the supported sentence is already scoped to a group ("Unused items …",
 * "Annual-plan customers who …"), when the exclusion may be about a group it leaves out. A
 * requirement ("must", "is required") never attaches: it is often a separate obligation. Nothing
 * attaches across a blank line or a heading.
 */
/**
 * "This applies only to …", "These terms apply to …", "The offer is limited to …": refers back to
 * the sentence before it. A demonstrative with any "applies / is limited / does not apply"; a
 * definite noun ("The offer", "The discount") only with an explicit limit ("only", "limited",
 * "does not apply", "not available"), so "The discount applies to the list price for twelve
 * months" (a clarification) does not attach.
 */
const RESTRICTS_ANAPHORIC = /^(?:(?:this|these|that|those)\b[^.;!?]{0,40}?\b(?:applies|apply|is\s+limited|are\s+limited|is\s+valid\s+only|are\s+valid\s+only|is\s+restricted|are\s+restricted|does\s+not\s+apply|do\s+not\s+apply|doesn't\s+apply|don't\s+apply|is\s+not\s+available|are\s+not\s+available|only\b)|the\s+(?:offer|discount|deal|benefit|promotion|program|programme|coverage|credit|rate|waiver|refund|warranty|guarantee|fee|price)\b[^.;!?]{0,40}?\b(?:applies\s+only|only\s+applies|apply\s+only|is\s+limited|are\s+limited|is\s+valid\s+only|is\s+restricted|does\s+not\s+apply|doesn't\s+apply|is\s+not\s+available|is\s+available\s+only|only\b))/i;
const RESTRICTS_LEAD = /^(?:only|except|excluding|unless|not\s+valid|not\s+available)\b/i;
/** "X are not eligible", "X are excluded", "X cannot be returned": an exclusion that names its own group. */
const RESTRICTS_EXCLUSION = [
  /\b(?:is|are)\s+(?:not\s+(?:eligible|covered|included|refundable|returnable|accepted|available)|excluded|ineligible|exempt)\b/i,
  /\b(?:does|do)\s+not\s+apply\b|\bdoesn't\s+apply\b|\bdon't\s+apply\b|\bnot\s+applicable\b/i,
  /\b(?:cannot|can't|can\s+not)\s+be\b/i,
];
const SUBJECT_END = /\b(?:is|are|was|were|can|cannot|can't|may|must|will|won't|receive|receives|get|gets|cover|covers|include|includes|cost|costs|take|takes|ship|ships|offer|offers|apply|applies|has|have|qualify|qualifies|earn|earns|pay|pays)\b/i;
const SUBJECT_FILLER = new Set(['the', 'a', 'an', 'our', 'your', 'all', 'every', 'each', 'any', 'you', 'we', 'they', 'it', 'this', 'these', 'most']);
/**
 * Is the supported sentence's subject already scoped to a group ("Unused items", "Annual-plan
 * customers who cancel …")? Then an exclusion that names a group ("Refunds are not available for
 * monthly plans", "Opened items are excluded") may be about one the sentence already leaves out.
 */
function scopedSubject(sentence: string): boolean {
  const m = SUBJECT_END.exec(sentence);
  const subject = m ? sentence.slice(0, m.index) : sentence;
  if (/\b(?:who|that|which|whose)\b/i.test(subject)) return true;
  return subject.toLowerCase().split(/[^a-z0-9-]+/).filter((w) => w && !SUBJECT_FILLER.has(w)).length >= 2;
}
const RESTRICTS_WEAK = /\b(?:must|(?:is|are)\s+required|requires?|need\s+to|needs\s+to)\b/i;
const RESTRICTION_WORDS = new Set(['this', 'these', 'that', 'those', 'appli', 'apply', 'applies', 'only', 'limit', 'limited', 'valid', 'avail', 'available', 'restrict', 'restricted', 'elig', 'eligible', 'exclud', 'excluded', 'cover', 'covered', 'includ', 'included', 'requir', 'required', 'must', 'need', 'cannot', 'not', 'offer', 'except']);

export interface FollowingRestriction {
  start: number;
  end: number;
  text: string;
  /** 'restricts': a restriction that refers back, leads with only/except/unless, or excludes a group from an unscoped sentence. 'maybe': an exclusion after a scoped sentence, or a requirement (never acted on). */
  kind: 'restricts' | 'maybe';
}

export function followingRestrictions(text: string, supportEnd: number): { supported: string; restrictions: FollowingRestriction[] } {
  const sentences = splitSentences(text);
  const i = sentences.findIndex((s) => s.start < supportEnd && s.end >= supportEnd);
  if (i < 0) return { supported: '', restrictions: [] };
  const supported = sentences[i];
  const keyStems = new Set(contentStems(supported.text).filter((st) => !NON_QUALIFIER_STEMS.has(st) && !RESTRICTION_WORDS.has(st)));
  const scoped = scopedSubject(supported.text.replace(/^\s*(?:[-*•]|\d+[.)])\s+/, ''));
  const out: FollowingRestriction[] = [];
  for (let k = i + 1; k < sentences.length && out.length < 4; k++) {
    const next = sentences[k];
    // A blank line or a heading ends the paragraph the supported sentence belongs to (the
    // splitter can keep a heading line inside the sentence before it: look at the text between).
    const between = text.slice(Math.min(supportEnd, sentences[k - 1].end), next.start);
    if (/\n\s*\n/.test(between) || /\n\s*#/.test(between) || /^\s*#/.test(next.text)) break;
    const item = /^\s*(?:[-*•]|\d+[.)])\s+/.test(text.slice(text.lastIndexOf('\n', next.start) + 1, next.end));
    const body = next.text.replace(/^\s*(?:[-*•]|\d+[.)])\s+/, '').trim();
    const exclusion = RESTRICTS_EXCLUSION.some((re) => re.test(body));
    const strong = RESTRICTS_ANAPHORIC.test(body) || RESTRICTS_LEAD.test(body) || (exclusion && !scoped);
    // An exclusion after a scoped sentence, or a requirement ("must", "is required"): reported as a
    // maybe, never acted on. Regulatory text follows a rule with separate obligations that carry
    // their own deadlines ("Quarterly submissions must be sent … no later than January 31"); code
    // cannot tell those from a condition (dev split: 7 faithful answers flagged).
    const weak = !strong && (exclusion || RESTRICTS_WEAK.test(body));
    if (strong) out.push({ start: next.start, end: next.end, text: body, kind: 'restricts' });
    else if (weak) out.push({ start: next.start, end: next.end, text: body, kind: 'maybe' });
    // A list keeps going while its items restrict; a plain sentence: only the very next one.
    if (!item || !(strong || weak)) break;
  }
  return { supported: supported.text, restrictions: out };
}

/**
 * Does the answer state this restriction somewhere? Its own words count (at least 40% of them),
 * not the words it shares with the supported sentence ("Carried-over days must be used by
 * March 31" after "…carry over up to five unused vacation days": "used", "March", "31").
 */
export function restatesRestriction(answer: string, restriction: string, supported = ''): boolean {
  const topic = new Set(contentStems(supported));
  const key = contentStems(restriction).filter((st) => !NON_QUALIFIER_STEMS.has(st) && !RESTRICTION_WORDS.has(st) && !topic.has(st));
  if (!key.length) return true;
  return coverage(key, contentStems(answer)) >= 0.4;
}

/** An explicit exception (rules 2.1.0): in a following sentence that limits this one, it is a dropped condition, not a maybe. */
const EXPLICIT_EXCEPTION = /\b(?:except|excluding|excludes?|excluded|other\s+than|with\s+the\s+exception\s+of|(?:does|do)\s+not\s+apply\s+to|doesn't\s+apply\s+to|not\s+applicable\s+to|not\s+included|not\s+eligible|ineligible)\b/i;

// ---------------------------------------------------------------------------
// Cut-off parts (12.2.0 live / 12.3.0 next): a claim that is word for word part of a source sentence,
// and stops short of it, has cut something off. Before, code called the cut-off part a qualifier only
// when it opened with a word from a fixed list ("unless", "provided", ", within" …), so a condition
// attached any other way ("…, once the access code has been activated", "… at the main office",
// "…, minus a $15 holding fee", "Once a complete package is received, …") went through as verbatim
// support: all ten flawed answers fresh set #4 let through, and all eight of h2h-v1's, were this.
// Now the default is the other way round. What the claim cuts off is a dropped condition unless code
// can show it is something separate: another clause, a reason, an aside, an example, a reference, a
// discourse marker, or a phrase that restricts nothing ("at all times").
// ---------------------------------------------------------------------------

/**
 * A trailing part that starts something separate from the claim's clause: another clause, a reason, an
 * aside after a comma (", which …"; without one, "… who starts between …" limits the noun), a definition (", by which we mean …"), an example, a reference, or a clause with its own
 * subject that describes rather than limits ("a weekly subscription you can cancel at any time").
 */
const CUT_SEPARATE_TAIL =
  /^(?:[,;:]\s*)?(?:(?:and|but|or|nor|so|yet|while|whereas|although|though|because|since|as\s+well\s+as)\b(?!\s+only\b)|(?<=[,;:]\s*)(?:which|who|whose)\b|(?:e\.g\.|i\.e\.|for\s+example|for\s+instance|such\s+as|including|namely|see|according\s+to|as\s+(?:described|stated|noted|explained|shown|set\s+out|defined)\b)|(?:by\s+which\s+\w+\s+means?|that\s+is|in\s+other\s+words|meaning|in\s+order\s+to|so\s+that|so\s+as\s+to|(?:after|before|from|by|until)\s+which|at\s+which\s+point)\b|(?:you|we|they|it|he|she|i)\s+(?:can|could|may|might|will|would|should|must|need|have|get|are|is|do)\b)/i;
/** A parenthetical reference after the claim: "(see § 3)", "(12 CFR 1005.2)", "(Form 2)". */
const CUT_REFERENCE = /^\(\s*(?:see|cf\.|§|section|sec\.|form|table|figure|appendix|\d+\s+(?:CFR|U\.S\.C\.))[^)]*\)$/i;
/**
 * A part in front of the claim that governs the clause after it ("If …,", "Once …,", "For annual plans, …").
 * Not "Following …": that opens background as often as a time ("Following an agreement with the council, …");
 * a phrase without a verb before a comma counts only when it names a time.
 */
const CUT_GOVERNING_LEAD =
  /^(?:if|when|whenever|once|unless|provided|providing|only|after|before|until|upon|where|wherever|while|as\s+long\s+as|so\s+long\s+as|as\s+soon\s+as|in\s+the\s+event|except|subject\s+to|for|in|on|at|during|within|from|beginning|starting|effective|as\s+of|to\s+the\s+extent|with|without|under|by)\b/i;
/** A discourse marker in front of the claim: nothing the claim needs. ("Otherwise" and "then" point at a condition: not here.) */
const CUT_MARKER_LEAD =
  /^(?:however|also|additionally|in\s+addition|furthermore|moreover|(?:please\s+)?note(?:\s+that)?|for\s+example|for\s+instance|in\s+general|as\s+a\s+reminder|importantly|finally|first(?:ly)?|second(?:ly)?|third(?:ly)?|thus|therefore|accordingly|similarly|likewise|in\s+short|in\s+summary)\s*[,:]?$/i;
/** A finite verb: a part carrying one before a comma is a clause of its own. */
const CUT_FINITE_VERB =
  /\b(?:is|are|was|were|has|have|had|can|cannot|could|will|would|may|might|must|shall|should|does|do|did|get|gets|pay|pays|offer|offers|receive|receives|apply|applies|cost|costs|take|takes|include|includes|require|requires|allow|allows)\b/i;
/** Where a clause of the claim's sentence ends and another begins. */
const CUT_CLAUSE_BREAK = /;\s+|,\s+(?:and|but|while|whereas|so|or|yet)\s+|\s+(?:-|—|–)\s+/;
/**
 * "and / but" straight into a predicate with no subject of its own (so it shares the claim's) that states a
 * requirement or a limit: "and requires …", "but needs …", "and must be …", "and applies only to …", "and is
 * limited to …", "and is available only to …", "and cannot be combined …", "and expires …".
 */
const SHARED_SUBJECT_LIMIT =
  /^,?\s*(?:and|but)\s+(?:also\s+)?(?:requires?|needs?|must|cannot|can\s+not|can't|(?:can|may)\s+only|expires?|excludes?|(?:applies|apply)\s+only|only\s+(?:applies|apply|covers?|includes?|works?)|(?:is|are)\s+(?:only|limited|restricted|subject\s+to|valid\s+only|not\s+(?:available|valid|refundable|transferable|eligible|combinable))|(?:is|are)\s+(?:available|valid|offered|open)\s+only)\b/i;
/** A claim reporting a one-time past event ("… were removed in 2024", "… opened last spring"), not a standing rule. */
function pastEvent(claim: string): boolean {
  if (/\b(?:was|were|had|did)\b/i.test(claim)) return true;
  return /\b[a-z]+ed\b/i.test(claim) && /\b(?:in\s+(?:19|20)\d\d|last\s+(?:year|month|week|spring|summer|fall|autumn|winter)|\d+\s+\w+\s+ago|yesterday|earlier\s+this\s+\w+)\b/i.test(claim);
}

/**
 * Is the rest of a sentence after a claim something separate from it, not a limit on it? Another clause,
 * a reason, an aside, an example or a reference (CUT_SEPARATE_TAIL); after a comma, a purpose ("…, to help
 * merchants …"), the next item of a list ("…, 0.55% for British pounds, and …"), background ("…, following
 * a vote by the trustees") or something included ("…, helmet included"); without one, a purpose ("… to help
 * merchants move their exports").
 */
export function separateTail(rest: string, claim = ''): boolean {
  const t = rest.trim();
  if (!t) return true;
  // 12.4.0 / 12.5.0: a second predicate sharing the claim's subject that states a requirement or a limit
  // ("… lasts 14 days and requires a valid payment method", "…, and is limited to …") is a condition on
  // what the claim states, not another clause.
  if (SHARED_SUBJECT_LIMIT.test(t)) return false;
  if (CUT_SEPARATE_TAIL.test(t)) return true;
  if (/^,\s*(?:to\s+[a-z]|(?:[$€£]\s?)?\d)/i.test(t)) return true;
  const first = t.replace(/^,\s*/, '').split(CUT_CLAUSE_BREAK)[0].replace(/[.!?]+$/, '');
  // ", following …" is background only after a one-time past event ("… were removed in 2024, following a vote
  // by the trustees"); after a standing rule it names a step that comes first ("Inactive accounts are closed
  // after 24 months, following two email reminders"): a condition (12.4.0 / 12.5.0, as in 12.0.0).
  if (/^,\s*following\b/i.test(t) && !TEMPORAL_WORD.test(first) && pastEvent(claim)) return true;
  if (/^,/.test(t) && /^(?:[\w-]+\s+){0,3}[\w-]+\s+(?:included|provided|supplied)$/i.test(first) && !/\bnot\b/i.test(first)) return true;
  // "to" opens a purpose when a verb follows ("… up to 500 to help merchants …") and a restriction when a
  // noun phrase does ("… to addresses within 10 miles", "… to the store", "… to Canada"): a lower-case word
  // that is not plural and not a determiner, pronoun or noun for people reads as the verb.
  return /^to\s+(?!(?:the|a|an|any|all|each|every|either|both|this|that|these|those|its|their|our|your|his|her|my|anyone|everyone|someone|them|us|you|people|staff|family|children|personnel|home|work|school)\b)[a-z]+(?<!s)\s+(?!(?:of|within|in|at|on|outside|inside|near)\b)/.test(t);
}

export interface CutOffPart {
  /** Before or after the claim, in its own sentence. */
  side: 'before' | 'after';
  /** The cut-off part, as the source words it. */
  text: string;
}

/**
 * What a claim found word for word at [start, end) of `text` cuts off its own sentence that is, as far
 * as code can tell, a condition on it: empty when the claim is its whole sentence, or when everything it
 * leaves out is separate from it.
 */
export function cutOffConditions(text: string, start: number, end: number, claim: string): CutOffPart[] {
  const sentence = sentenceAround(text, start, end);
  const claimStems = new Set(contentStems(claim));
  const adds = (t: string) => contentStems(t).some((st) => !NON_QUALIFIER_STEMS.has(st) && !claimStems.has(st));
  const out: CutOffPart[] = [];

  // Before the claim.
  // The splitter can keep a previous sentence or a heading line attached ("… 21.9 percent APR. Cardholders
  // …", "# Pricing\n\nThe Team plan …"): only the claim's own sentence, on its own line, counts.
  const before = text.slice(sentence.start, start);
  const ownStart = [...before.matchAll(/[.!?]["'”’)\]]*\s+(?=["“(]?[A-Z0-9]|$)|\n\s*/g)].pop();
  const lead = before.slice(ownStart ? (ownStart.index ?? 0) + ownStart[0].length : 0).replace(SENTENCE_LABEL, '').replace(/^[\s"'“‘(]+/, '').trimEnd();
  if (lead && adds(lead) && !CUT_MARKER_LEAD.test(lead)) {
    const governing = CUT_GOVERNING_LEAD.test(lead);
    const endsClause = /;$/.test(lead);
    const endsCoordinator = /(?:^|[\s,])(?:and|but|or|nor|yet|so)$/i.test(lead);
    const endsComma = /,$/.test(lead);
    const take = endsClause
      ? false
      : endsCoordinator
        ? governing
        : /:$/.test(lead)
          ? governing // a label ("Updated March 1, 2026:", "Note:") unless it opens like a condition ("For annual plans:")
          : endsComma
            ? governing || (!CUT_FINITE_VERB.test(lead) && TEMPORAL_WORD.test(lead)) // "Each year," restricts; "Following an agreement with the council," is background
          : true; // the claim starts inside a clause: its subject or a modifier of it is cut off
    if (take) out.push({ side: 'before', text: lead.replace(/[,:;]$/, '').trim() });
  }

  // After the claim: the rest of its clause, up to where another clause begins.
  const rest = text.slice(end, sentence.end).split(/(?<=[.!?]["'”’)\]]*)\s+(?=["“(]?[A-Z0-9])|\n/)[0].replace(/[\s.!?"'”’]+$/, '');
  if (rest.trim() && !separateTail(rest, claim)) {
    // A shared-subject limit (", and is limited to …") is named from its "and"; otherwise the rest of the clause.
    const seg = (SHARED_SUBJECT_LIMIT.test(rest.trim()) ? rest.replace(/^[\s,]+/, '').replace(CUT_CLAUSE_BREAK, '\u0000').split('\u0000')[0] : rest.split(CUT_CLAUSE_BREAK)[0]).replace(/^[\s,;:]+/, '').trim();
    const phrase = seg.replace(/\)$/, '').replace(/^\(/, '').trim();
    if (seg && adds(seg) && !CUT_REFERENCE.test(seg) && !isUniversalPhrase(phrase) && !isVacuousQualifier(phrase)) out.push({ side: 'after', text: seg });
  }
  return out;
}

/**
 * Qualifier comparison for a claim that IS a span of the source. Being
 * verbatim guarantees the claim contains exactly the span's text, so:
 *   - a material condition / time window / scope lying wholly or partly
 *     outside the span is not in the claim: dropped;
 *   - the rest of the clause after the span, when it opens like a qualifier
 *     ("in Canada and the UK", "for annual plans", "only if ..."), is dropped;
 *   - everything inside the span is preserved.
 */
function verbatimQualifiers(claim: string, ctx: { start: number; end: number; text: string }, span: { start: number; end: number }, sourceText?: string): QualifierComparison {
  const base = compareQualifiers(claim, ctx.text);
  const s0 = span.start - ctx.start;
  const s1 = span.end - ctx.start;
  const rows: QualifierRow[] = base.rows.filter((r) => !(r.claim_text === null && r.source_text !== null && ['condition', 'time_range', 'scope'].includes(r.type)));
  const dropped: QualifierRow[] = [];
  const claimStems = new Set(contentStems(claim));
  // Where the span's own sentence ends inside the context: text past it is an
  // attached following sentence, which code reads as ambiguous, not dropped.
  const sentenceEnd = (() => {
    const m = /[.!?](\s|$)/.exec(ctx.text.slice(s1 - 1));
    return m ? s1 - 1 + m.index + 1 : ctx.text.length;
  })();
  const claimNorm = normalize(claim).toLowerCase();
  for (const q of extractQualifiers(ctx.text)) {
    if (!q.material || !['condition', 'time_range', 'scope'].includes(q.type)) continue;
    const outsideText = ctx.text.slice(q.start, Math.max(q.start, Math.min(q.end, s0))) + ' ' + ctx.text.slice(Math.max(q.start, s1), Math.max(q.end, s1));
    // A qualifier lying wholly outside the verbatim span is not in the claim unless
    // the claim restates it word for word; its words turning up elsewhere in the
    // claim ("…in the blend" vs "If you blend …") is not a restatement.
    const wholeOutside = q.end <= s0 || q.start >= s1;
    const missing = wholeOutside
      ? claimNorm.includes(normalize(q.text).toLowerCase())
        ? []
        : contentStems(q.text).filter((st) => !NON_QUALIFIER_STEMS.has(st)).concat(['(outside the quoted span)'])
      : contentStems(outsideText).filter((st) => !NON_QUALIFIER_STEMS.has(st) && !claimStems.has(st));
    const inNextSentence = q.start >= sentenceEnd;
    // 12.2.0 / 12.3.0: a qualifier in the rest of the claim's sentence, when that rest is something separate
    // (", which most cafes in town already use", ", after which the box office closes until 6 pm"), limits
    // that separate part, not the claim.
    if (sourceText !== undefined && q.start >= s1 && !inNextSentence && missing.length && separateTail(ctx.text.slice(s1, sentenceEnd), claim)) continue;
    const nextException = inNextSentence && EXPLICIT_EXCEPTION.test(q.text);
    const row: QualifierRow = {
      type: q.type,
      claim_text: missing.length ? null : q.text,
      source_text: q.text,
      status: !missing.length ? 'preserved' : inNextSentence && !nextException ? 'ambiguous' : 'dropped',
      material: true,
      note: !missing.length ? 'inside the quoted span' : nextException ? 'an exception in the following sentence, which limits this one' : inNextSentence ? 'in the following sentence; may limit the claim' : 'part of the source sentence the claim stops short of',
      proposed_by: 'code',
    };
    rows.push(row);
    if (row.status === 'dropped') dropped.push(row);
  }
  // The rest of the span's sentence after it, when it opens like a qualifier.
  const rest = ctx.text.slice(s1, sentenceEnd).replace(/^[\s.!?]+$/, '');
  const timeLead = COMMA_TIME_LEAD.test(rest) && TEMPORAL_WORD.test(rest.split(/[.;!?]/)[0]);
  const restLead = COMMA_QUALIFIER_LEAD.test(rest) || timeLead || (!/^\s*[,;]/.test(rest) && QUALIFIER_LEAD.test(rest));
  if (rest.trim() && restLead && !dropped.some((d) => d.source_text && rest.includes(d.source_text.slice(-12)))) {
    const phrase = rest.replace(/^[,;]?\s*/, '').split(/[.;!?]|,\s+(?:and|but|while|so)\s/)[0].trim();
    if (contentStems(phrase).some((st) => !NON_QUALIFIER_STEMS.has(st) && !claimStems.has(st))) {
      const row: QualifierRow = { type: 'scope', claim_text: null, source_text: phrase, status: 'dropped', material: true, note: 'rest of the source clause, cut off by the claim', proposed_by: 'code' };
      rows.push(row);
      dropped.push(row);
    }
  }
  // What the claim cuts off its own sentence (12.2.0 / 12.3.0), where no row above names it already.
  if (sourceText !== undefined) {
    for (const cut of cutOffConditions(sourceText, span.start, span.end, claim)) {
      const norm = normalize(cut.text).toLowerCase();
      if (dropped.some((d) => d.source_text && (norm.includes(normalize(d.source_text).toLowerCase()) || normalize(d.source_text).toLowerCase().includes(norm)))) continue;
      const row: QualifierRow = {
        type: 'condition',
        claim_text: null,
        source_text: cut.text,
        status: 'dropped',
        material: true,
        note: cut.side === 'before' ? 'opens the source sentence the claim is part of, and governs it' : 'rest of the source sentence, cut off by the claim',
        proposed_by: 'code',
      };
      rows.push(row);
      dropped.push(row);
    }
  }
  return {
    rows,
    dropped,
    contradicted: base.contradicted,
    ambiguous: rows.filter((r) => r.status === 'ambiguous' && r.material),
    matchedValues: base.matchedValues,
    unmatchedValues: base.unmatchedValues,
  };
}

function checkKind(kind: 'number' | 'date' | 'negation' | 'modality'): DeterministicCheck['kind'] {
  return kind === 'modality' ? 'qualifiers' : kind;
}

function conflictReason(kind: 'number' | 'date' | 'negation' | 'modality'): FailureReason {
  if (kind === 'modality') return 'qualifier_loss';
  return kind === 'number' ? 'number_mismatch' : kind === 'date' ? 'date_mismatch' : 'negation';
}

/**
 * Decide from code alone, or return null when a model is needed.
 * Order matters: an internal arithmetic error, then conflicts between
 * passages, then verbatim support / verbatim qualifier loss, then template
 * contradictions, then external comparisons and predictions.
 */
/** A sentence that reads as a change of a value, not a statement of one. */
// ---------------------------------------------------------------------------
// Dropped conditions (10.0.0, the owner's long-source brief of 2026-12-02, V07): an answer that restates
// a requirement without its exception or condition ("…, unless the workspace is offline", "Except
// for plugins, …", "…, provided that …", "… if the reviewer has not canceled it") is a dropped
// condition, and the result names the clause. Before, when the answer was reworded, a model that
// read it as "not in the sources" was the result, with no clause named.
// ---------------------------------------------------------------------------

/** A condition clause at the end of a sentence (after a comma, or plain "if … not …"), or opening it. */
const TRAILING_CONDITION = /(?:,\s*|\s+)((?:unless|except(?:\s+(?:when|where|if|that|for|in))?|provided(?:\s+that)?|providing\s+that|only\s+(?:if|when|where)|as\s+long\s+as|so\s+long\s+as|if\s+[^,.;]{1,80}?\b(?:is|are|has|have|does|do|was|were)\s+not\b|if\s+[^,.;]{1,80}?\bnot\b)[^.;]*?)\s*[.;]?\s*$/i;
const LEADING_CONDITION = /^((?:except(?:\s+(?:for|when|where|in))?|unless|provided(?:\s+that)?|only\s+(?:if|when|where)|as\s+long\s+as)\s+[^,]{1,120}),\s*/i;
const NUMBER_TOKEN = /\d+(?:[.,]\d+)*/g;
const SENTENCE_LABEL = /^(?:[A-Z][A-Z0-9]{0,7}-\d{1,6}(?:\.\d+)*\s*[:\u2013\u2014-]\s*|[-*\u2022]\s+|\(?[a-z0-9]{1,3}\)\s+)/;
const POINTER_CLAUSE = /^(?:except|unless)\s+(?:as\s+)?(?:otherwise\s+)?(?:provided|specified|stated|set\s+out|described|noted|required|permitted|indicated)\b|^(?:except|unless)\s+otherwise\b/i;

export interface DroppedCondition {
  source: HashedSource;
  /** The source sentence. */
  start: number;
  end: number;
  /** The condition clause in it, as the source words it. */
  clause: string;
  /** The clause's content words, without its opening word ("unless", "provided that" …). */
  clauseStems: string[];
  clauseStart: number;
  clauseEnd: number;
}

/**
 * The source sentence a claim restates without its condition clause: every number the claim states
 * is in it, the claim covers at least 75% of the content words the sentence has apart from the clause
 * (and the sentence covers 70% of the claim's), and the claim states fewer than half of the clause's
 * content words. The best such sentence, when one stands out.
 */
export function droppedConditionIn(claimRaw: string, sources: HashedSource[]): DroppedCondition | null {
  const claim = stripMarkers(claimRaw);
  const claimStems = contentStems(claim);
  if (claimStems.length < 4) return null;
  const claimNums = new Set(claim.match(NUMBER_TOKEN) ?? []);
  let best: (DroppedCondition & { score: number }) | null = null;
  let runnerUp = 0;
  for (const s of sources) {
    for (const r of splitSentences(s.text)) {
      const text = r.text;
      // Cheap filters first: a condition word, and every number the claim states.
      if (!/\b(?:unless|except|provided|providing|only\s+(?:if|when|where)|as\s+long\s+as|if\b)/i.test(text)) continue;
      const nums = new Set(text.match(NUMBER_TOKEN) ?? []);
      if ([...claimNums].some((n) => !nums.has(n))) continue;
      // A label the sentence opens with ("EX-0101: ", "- ", "(b) ") is not part of what it says.
      const label = text.match(SENTENCE_LABEL)?.[0] ?? '';
      const lead = text.slice(label.length).match(LEADING_CONDITION);
      const trail = lead ? null : text.match(TRAILING_CONDITION);
      const m = lead ?? trail;
      if (!m) continue;
      const clause = m[1].trim().replace(/[.;,]+$/, '');
      // A clause that only points elsewhere ("Except as provided in paragraph (b)(3)", "unless
      // otherwise stated") is a cross-reference, not a condition the claim drops.
      if (POINTER_CLAUSE.test(clause)) continue;
      const clauseAt = text.indexOf(clause);
      const main = lead ? text.slice(label.length + m[0].length) : text.slice(label.length, m.index);
      const mainStems = contentStems(main);
      if (mainStems.length < 4) continue;
      const clauseStems = contentStems(clause.replace(/^(?:unless|except(?:\s+(?:when|where|if|that|for|in))?|provided(?:\s+that)?|providing\s+that|only\s+(?:if|when|where)|as\s+long\s+as|so\s+long\s+as|if)\s+/i, ''));
      if (!clauseStems.length) continue;
      const covMain = coverage(mainStems, claimStems);
      const covClaim = coverage(claimStems, mainStems);
      if (covMain < 0.75 || covClaim < 0.7) continue;
      if (coverage(clauseStems, claimStems) >= 0.5) continue;
      // The claim must not state a condition of its own in the same words.
      const score = covMain + covClaim;
      if (!best || score > best.score) {
        runnerUp = best?.score ?? runnerUp;
        best = { source: s, start: r.start, end: r.end, clause, clauseStems, clauseStart: r.start + clauseAt, clauseEnd: r.start + clauseAt + clause.length, score };
      } else runnerUp = Math.max(runnerUp, score);
    }
  }
  if (!best || best.score - runnerUp < 0.05) return null;
  const { score: _score, ...found } = best;
  void _score;
  return found;
}

const CHANGE_CUE = /\b(?:(?:is|are|was|were|will be)\s+now|now\s+(?:is|are|requires?|allows?|limits?)|(?:changed|updated|revised|amended|increased|decreased|reduced|raised|lowered|extended|shortened)\s+(?:from|to)|replac(?:es|ed|ing)|supersed(?:es|ed|ing)|effective\s+(?:from|on|as of|immediately)|previously|no longer|instead of|as of (?:revision|version|\d))\b/i;

/** The paragraph (text between blank lines) around a position. */
function paragraphAt(text: string, at: number): { start: number; end: number } {
  const a = text.lastIndexOf('\n\n', at);
  const b = text.indexOf('\n\n', at);
  return { start: a < 0 ? 0 : a + 2, end: b < 0 ? text.length : b };
}

/**
 * Template conflicts that are near twins of a word-for-word match: in the same source, in another
 * paragraph, and not reading as a change. Only when the claim is found exactly or normalized.
 */
/**
 * A newer passage on the same topic (dated later, or announcing that it replaces earlier terms) may
 * supersede support in an older one in different words: code cannot tell, so it defers. Used by the
 * verbatim rule and, from 11.0.0, by the value-passage rule, so both hold back in the same places.
 */
function supersededRisk(claim: string, sources: HashedSource[], supporting: HashedSource): boolean {
  const mine = sourceRecency(supporting);
  const claimStems = contentStems(claim);
  return sources.some((s) => {
    if (s.id === supporting.id) return false;
    const r = sourceRecency(s);
    const newer = (r.day !== null && (mine.day === null || r.day > mine.day)) || (r.superseding && !mine.superseding);
    return newer && coverage(claimStems, s.text) >= 0.5;
  });
}

export function nearTwins(facts: CodeFacts): CodeFacts['templateConflicts'] {
  const w = facts.whole;
  if (!w || (w.match !== 'exact' && w.match !== 'normalized')) return [];
  const own = paragraphAt(w.source.text, w.start);
  return facts.templateConflicts.filter((c) => {
    if (c.kind === 'modality' || c.source.id !== w.source.id) return false;
    const p = paragraphAt(c.source.text, c.start);
    if (p.start === own.start) return false;
    // The conflicting sentence itself, and the one after it, must not read as a change.
    const after = c.source.text.slice(c.end, Math.min(p.end, c.end + 300));
    return !CHANGE_CUE.test(c.source.text.slice(Math.max(p.start, c.start - 200), c.end) + after);
  });
}

export function decideByCode(claimRaw: string, sources: HashedSource[], facts: CodeFacts = codeFacts(claimRaw, sources)): Decision | null {
  const claim = stripMarkers(claimRaw);
  const checks: DeterministicCheck[] = [];
  if (facts.arithmetic) checks.push(facts.arithmetic);

  // R-ADVISORY-LABELED (13.0.0): the answer labels this sentence as advice or a disclaimer; it is not a claim the
  // sources must state, so it is never a dropped condition or a missing passage.
  if (isAdvisory(claim)) {
    return {
      verdict: 'unverifiable',
      failure_reason: 'out_of_scope',
      rule_id: 'R-ADVISORY-LABELED',
      resolved_by: 'code',
      spans: [],
      context: null,
      qualifiers: [],
      checks: [...checks, { kind: 'span_match', result: 'inconclusive', detail: 'the answer labels this as advice or a disclaimer, not as something the sources state' }],
      discarded_quotes: 0,
      internal_score: 0.9,
    };
  }

  // R-ARITH: the claim's own arithmetic is wrong, and its operands are in a passage.
  if (facts.arithmetic?.result === 'fail') {
    const operandSpan = sources
      .map((s) => ({ s, q: extractQuantities(claim).find((q) => q.dimension !== 'plain' && s.text.includes(q.raw.trim())) }))
      .find((x) => x.q);
    if (operandSpan?.q) {
      const at = operandSpan.s.text.indexOf(operandSpan.q.raw.trim());
      const ctx = contextOf(operandSpan.s, { start: at, end: at + operandSpan.q.raw.trim().length });
      return {
        verdict: 'contradicted',
        failure_reason: 'arithmetic_error',
        rule_id: 'R-ARITH-CONTRADICTED',
        resolved_by: 'code',
        spans: [asSpan(operandSpan.s, ctx.start, ctx.end, 'conflicts')],
        context: { source_id: ctx.source_id, start: ctx.start, end: ctx.end },
        qualifiers: [],
        checks,
        discarded_quotes: 0,
        internal_score: 0.93,
      };
    }
  }

  const supportSources = new Set<string>([
    ...(facts.whole ? [facts.whole.source.id] : []),
    ...facts.templateSupports.map((t) => t.source.id),
  ]);
  // Near twins (10.0.0, the long-source brief's V05): a long specification repeats sentence patterns for
  // different items ("Rationale: required by the data protection review of revision 18." under one
  // requirement, "… revision 12." under another). A claim that is one of those sentences word for
  // word is that sentence; the same pattern with another value in another part of the same document
  // is a different statement, not a second passage disagreeing with it. Not when the other sentence
  // reads as a change ("now", "changed", "replaces", "effective", "no longer" …), and never across
  // documents, where the conflict rules below still decide.
  const twins = nearTwins(facts);
  const conflictSources = new Set(facts.templateConflicts.filter((t) => t.kind !== 'modality' && !twins.includes(t)).map((t) => t.source.id));
  if (twins.length) checks.push({ kind: 'span_match', result: 'pass', detail: `${twins.length} similar sentence${twins.length === 1 ? '' : 's'} elsewhere in ${facts.whole!.source.id} state${twins.length === 1 ? 's' : ''} other values about other items; the claim is that source's own sentence, word for word` });

  // Passages disagree with each other about this exact sentence.
  if (supportSources.size && conflictSources.size) {
    const involved = sources.filter((s) => supportSources.has(s.id) || conflictSources.has(s.id));
    const gov = governingSource(involved.map(sourceRecency));
    checks.push(gov.check);
    if (gov.source_id && conflictSources.has(gov.source_id) && !supportSources.has(gov.source_id)) {
      const c = facts.templateConflicts.find((t) => t.source.id === gov.source_id)!;
      const ctx = contextOf(c.source, c);
      return {
        verdict: 'contradicted',
        failure_reason: 'superseded',
        rule_id: 'R-SUPERSEDED',
        resolved_by: 'code',
        spans: [asSpan(c.source, c.start, c.end, 'conflicts')],
        context: { source_id: ctx.source_id, start: ctx.start, end: ctx.end },
        qualifiers: [],
        checks: [...checks, { kind: checkKind(c.kind), result: 'fail', detail: c.detail }],
        discarded_quotes: 0,
        internal_score: 0.88,
      };
    }
    if (!gov.source_id) {
      const c = facts.templateConflicts[0];
      const sup = facts.whole ?? { source: facts.templateSupports[0].source, start: facts.templateSupports[0].start, end: facts.templateSupports[0].end };
      return {
        verdict: 'unverifiable',
        failure_reason: 'conflicting_sources',
        rule_id: 'R-CONFLICTING-SOURCES',
        resolved_by: 'code',
        spans: [asSpan(sup.source, sup.start, sup.end, 'supports'), asSpan(c.source, c.start, c.end, 'conflicts')],
        context: null,
        qualifiers: [],
        checks,
        discarded_quotes: 0,
        internal_score: 0.8,
      };
    }
    // Governing passage supports: fall through to the support rules below,
    // considering only that passage.
  }

  // A newer passage may supersede verbatim support in an older one (supersededRisk, shared with the
  // value-passage rule).
  const superseded = (supporting: HashedSource): boolean => supersededRisk(claim, sources, supporting);
  // Another passage states every value the claim states, about the same thing:
  // a template conflict elsewhere may be conflicting sources, not a contradiction.
  const valuesElsewhere = (exclude: string): boolean => {
    const values = extractQuantities(claim).filter((q) => q.dimension !== 'plain');
    if (!values.length) return false;
    const claimStems = contentStems(claim);
    return sources.some(
      (s) =>
        s.id !== exclude &&
        s.text.split(/(?<=[.!?;])\s+/).some((sent) => {
          const qs = extractQuantities(sent);
          return values.every((v) => qs.some((q) => compareQuantities(v, q) === 'equal')) && coverage(claimStems, sent) >= 0.5;
        }),
    );
  };

  // R-VERBATIM: the claim is in a passage word for word.
  if (facts.whole && !(conflictSources.size && !supportSources.has(facts.whole.source.id)) && !superseded(facts.whole.source)) {
    const w = facts.whole;
    const ctx = contextOf(w.source, w);
    const cmp = verbatimQualifiers(w.core ?? claim, ctx, w, w.source.text);
    const span = asSpan(w.source, w.start, w.end, 'supports', w.match, w.distance);
    checks.push({ kind: 'span_match', result: 'pass', detail: w.leadIn ? `after the lead-in "${w.leadIn}", claim found ${w.match === 'exact' ? 'verbatim' : `(${w.match})`} in ${w.source.id}` : `claim found ${w.match === 'exact' ? 'verbatim' : `(${w.match})`} in ${w.source.id}` });
    checks.push({ kind: 'qualifiers', result: cmp.dropped.length ? 'fail' : 'pass', detail: cmp.dropped.length ? `dropped: ${cmp.dropped.map((d) => d.source_text).join('; ')}` : 'no material qualifier dropped' });
    if (cmp.dropped.length) {
      return {
        verdict: 'unsupported',
        failure_reason: 'qualifier_loss',
        rule_id: 'R-VERBATIM-QUALIFIER-LOSS',
        resolved_by: 'code',
        spans: [span, ...cmp.dropped.map(() => asSpan(w.source, ctx.start, ctx.end, 'qualifies'))].slice(0, 2),
        context: { source_id: w.source.id, start: ctx.start, end: ctx.end },
        qualifiers: cmp.rows,
        checks,
        discarded_quotes: 0,
        internal_score: 0.92,
      };
    }
    const deferred = cmp.rows.some((r) => r.status === 'ambiguous' && r.claim_text === null && r.source_text !== null);
    if (cmp.contradicted.length === 0 && !deferred) {
      return {
        verdict: 'supported',
        failure_reason: null,
        rule_id: 'R-VERBATIM-SUPPORTED',
        resolved_by: 'code',
        spans: [span],
        context: { source_id: w.source.id, start: ctx.start, end: ctx.end },
        qualifiers: cmp.rows.map((r) => (r.status === 'ambiguous' ? { ...r, status: 'preserved' as const, note: `${r.note}; claim is verbatim source text` } : r)),
        checks,
        discarded_quotes: 0,
        internal_score: w.match === 'exact' ? 0.97 : w.match === 'normalized' ? 0.95 : 0.92,
      };
    }
  }

  // R-TEMPLATE-MODALITY: identical to a source sentence except that the claim makes
  // firmer what the source leaves open ("may" → "will"). Not a contradiction —
  // the source does not say it will not — but support exists only once the
  // modal qualifier is dropped: qualifier loss.
  const first = facts.templateConflicts[0];
  if (first?.kind === 'modality' && !supportSources.size && !superseded(first.source)) {
    const ctx = contextOf(first.source, first);
    return {
      verdict: 'unsupported',
      failure_reason: 'qualifier_loss',
      rule_id: 'R-TEMPLATE-MODALITY',
      resolved_by: 'code',
      spans: [asSpan(first.source, first.start, first.end, 'qualifies')],
      context: { source_id: first.source.id, start: ctx.start, end: ctx.end },
      qualifiers: [
        { type: 'modality', claim_text: first.claim_text ?? null, source_text: first.source_text ?? null, status: 'contradicted', material: true, note: 'claim states as firm what the source states as possible or advised', proposed_by: 'code' },
      ],
      checks: [...checks, { kind: 'qualifiers', result: 'fail', detail: first.detail }],
      discarded_quotes: 0,
      internal_score: 0.93,
    };
  }

  // R-TEMPLATE: identical to a source sentence except one value or a negation.
  if (facts.templateConflicts.length && first.kind !== 'modality' && !supportSources.size && !valuesElsewhere(facts.templateConflicts[0].source.id) && !superseded(facts.templateConflicts[0].source)) {
    const c = facts.templateConflicts[0];
    const ctx = contextOf(c.source, c);
    return {
      verdict: 'contradicted',
      failure_reason: conflictReason(c.kind),
      rule_id: c.kind === 'negation' ? 'R-TEMPLATE-NEGATION' : 'R-TEMPLATE-VALUE',
      resolved_by: 'code',
      spans: [asSpan(c.source, c.start, c.end, 'conflicts')],
      context: { source_id: c.source.id, start: ctx.start, end: ctx.end },
      qualifiers: [],
      checks: [...checks, { kind: checkKind(c.kind), result: 'fail', detail: c.detail }],
      discarded_quotes: 0,
      internal_score: 0.95,
    };
  }

  // R-EXTERNAL-COMPARATIVE / R-OUT-OF-SCOPE: nothing in the passages could settle it.
  if (facts.comparative || facts.outOfScope) {
    return {
      verdict: 'unverifiable',
      failure_reason: facts.comparative ? 'comparative' : 'out_of_scope',
      rule_id: facts.comparative ? 'R-EXTERNAL-COMPARATIVE' : 'R-OUT-OF-SCOPE',
      resolved_by: 'code',
      spans: [],
      context: null,
      qualifiers: [],
      checks,
      discarded_quotes: 0,
      internal_score: 0.85,
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Model proposals, checked in code
// ---------------------------------------------------------------------------

interface Located {
  source: HashedSource;
  span: Span;
}

function locateEvidence(adj: Adjudication, sources: HashedSource[]): { located: Located[]; discarded: number } {
  const located: Located[] = [];
  let discarded = 0;
  for (const e of adj.evidence ?? []) {
    const named = sources.find((s) => s.id === e.source_id);
    const order = named ? [named, ...sources.filter((s) => s !== named)] : sources;
    let found: Located | null = null;
    for (const s of order) {
      // A model's quote is located through a difference in letter case or in the space before a unit
      // ("-14 lufs", "-14LUFS"): it is the same passage of the same document (10.1.0, item 3). This
      // only ever settles whether the quote is real; the whole-claim verbatim rule stays strict.
      const r = locateQuote(s.text, e.quote, { tolerateCaseAndUnitSpacing: true });
      if (r.ok) {
        found = { source: s, span: asSpan(s, r.span.start, r.span.end, e.role, r.span.match_type, r.span.edit_distance) };
        break;
      }
    }
    if (found) located.push(found);
    else discarded++;
  }
  return { located, discarded };
}

/**
 * The part of a quoted passage a claim's qualifiers are read from (3.0.0). A model's quote
 * may run over several sentences; the sentences that share the claim's content are its
 * context, and the others (another fact on the same line, the "Q:" before an FAQ answer) are
 * not. The clause context is then rebuilt from the narrowed range, so a following sentence
 * that limits it ("This does not apply to …") is still pulled in. With no sentence sharing a
 * third of the claim's content words, the whole quote stands.
 */
/**
 * The source sentences a span touches, joined: the passage itself, not the paragraph around it. The
 * scope test reads this and not contextOf, so a rationale line in the same paragraph is not counted as
 * something the passage says and the claim does not (12.0.0).
 */
function spanSentences(source: HashedSource, span: { start: number; end: number }): string {
  return splitSentences(source.text)
    .filter((x) => x.end > span.start && x.start < span.end)
    .map((x) => x.text)
    .join(' ');
}

function narrowedContext(source: HashedSource, span: { start: number; end: number }, claim: string) {
  const overlapping = splitSentences(source.text).filter((s) => s.end > span.start && s.start < span.end);
  if (overlapping.length > 1) {
    const stems = contentStems(claim);
    const covering = overlapping.filter((s, i) => coverage(stems, s.text) >= 0.34 || (i > 0 && /\?$/.test(overlapping[i - 1].text.trim()) && /^(?:A\s*:\s*)?(?:No|Yes)[.,!]?$/i.test(s.text.trim()) && coverage(stems, overlapping[i - 1].text) >= 0.34));
    if (covering.length && covering.length < overlapping.length) {
      const ctx = contextOf(source, { start: Math.max(span.start, covering[0].start), end: Math.min(span.end, covering[covering.length - 1].end) });
      return rulesNext() ? ownClauses(ctx, claim) : ctx;
    }
  }
  const ctx = contextOf(source, span);
  return rulesNext() ? ownClauses(ctx, claim) : ctx;
}

/**
 * rules-next: the clauses of a context that are about the claim. A clause with its own verb that
 * shares no content word with the claim is another fact joined to it ("A medium shall be placed
 * on the deny list when …, and shall be removed from it within 10 minutes of …"): its window or
 * condition does not limit the claim. Leading conditions and exception clauses always stay.
 */
const OWN_VERB = /\b(?:shall|must|will|may|can|should|is|are|was|were|has|have|had|does|do)\b|^[a-z]+(?:ed|en)\b/i;
/** Coordinated predicates without a comma: "… retained for 7 years and shall not be deletable …". */
const AND_PREDICATE = /\s+and\s+(?=(?:shall|must|will|may|can|should|is|are|does|do|has|have)\b)|,?\s+and\s+(?=[a-z]+(?:ed|en)\b)|,\s+(?=[a-z]+(?:ed|en)\b)/gi;
function predicateClauses(r: { start: number; end: number; text: string }): { start: number; end: number; text: string }[] {
  const out: { start: number; end: number; text: string }[] = [];
  for (const c of splitClauses(r)) {
    let last = 0;
    for (const m of c.text.matchAll(AND_PREDICATE)) {
      const i = m.index ?? 0;
      if (i > last) out.push({ start: c.start + last, end: c.start + i, text: c.text.slice(last, i) });
      last = i + m[0].length;
    }
    out.push({ start: c.start + last, end: c.end, text: c.text.slice(last) });
  }
  return out;
}
/**
 * rules-next: the predicate clause that states the claim (most of its words), with any leading
 * condition clause; another predicate in the sentence ("shall not interrupt tap acceptance and
 * shall interrupt back-office functions for no more than 15 minutes") has its own polarity.
 */
function claimClause(ctx: { start: number; end: number; text: string }, claim: string): string {
  // Only coordinated modal predicates are separated: a contrast ("…, but it does not") or a
  // consequence ("…, so automations stop") carries polarity that belongs to the claim's fact.
  const parts = ctx.text.split(/\s+and\s+(?=(?:shall|must|will|may|can|should)\b)/i);
  if (parts.length < 2) return ctx.text;
  const stems = contentStems(claim);
  const cov = parts.map((p) => coverage(stems, p));
  const best = cov.indexOf(Math.max(...cov));
  return cov[best] >= 0.34 ? parts[best] : ctx.text;
}

function ownClauses(ctx: { source_id: string; start: number; end: number; text: string }, claim: string) {
  const clauses = predicateClauses({ start: ctx.start, end: ctx.end, text: ctx.text });
  if (clauses.length < 2) return ctx;
  const stems = contentStems(claim);
  const cov = clauses.map((c) => coverage(stems, c.text));
  const best = cov.indexOf(Math.max(...cov));
  // Only a context with one clause clearly about the claim is narrowed, and only after it: a
  // leading clause is a condition or the subject's own setting; a trailing clause with its own
  // verb that is not about the claim is another fact.
  if (cov[best] < 0.34) return ctx;
  const about = (i: number) =>
    cov[i] >= 0.34 ||
    !OWN_VERB.test(clauses[i].text) ||
    /^(?:if|when|unless|provided|only|except|excluding|however|but)\b/i.test(clauses[i].text) ||
    EXPLICIT_LIMIT.test(clauses[i].text) ||
    /\b(?:excluded|not\s+included|not\s+eligible|ineligible|does\s+not\s+apply|do\s+not\s+apply)\b/i.test(clauses[i].text);
  let last = best;
  while (last + 1 < clauses.length && about(last + 1)) last++;
  if (last === clauses.length - 1) return ctx;
  const end = clauses[last].end;
  return { source_id: ctx.source_id, start: ctx.start, end, text: ctx.text.slice(0, end - ctx.start) };
}

/**
 * 13.0.0: the requirements a context states beside the claim's own ("To qualify, the item must be unused and in its
 * original packaging, and you must include the order number with the return": for a claim about the order number, the
 * packaging requirement is a sibling). Only when the claim's clause is itself a requirement (must, shall, required …),
 * and only clauses that are requirements too, share under a third of the claim's content words, and are no condition
 * or exception (if, when, unless, only, except …). A lead-in before the first comma ("To qualify") belongs to every
 * clause and is never part of a sibling. Code only; a scope or condition clause without an obligation stays in scope.
 */
const OBLIGATION = /\b(?:must|shall|should|needs?\s+to|has\s+to|have\s+to|(?:is|are)\s+required\s+to|required)\b/i;
const CONDITION_START = /^(?:if|when|whenever|unless|provided|only|except|excluding|however|but|as\s+long\s+as|so\s+long\s+as|subject\s+to|before|after|until|once|within)\b/i;
const SHARED_LEAD = /^((?:to|in\s+order\s+to|for)\b[^,;]{1,60}),\s*/i;
export function siblingRequirements(ctx: string, claim: string): string[] {
  const clauses = predicateClauses({ start: 0, end: ctx.length, text: ctx });
  if (clauses.length < 2) return [];
  const stems = contentStems(claim);
  const cov = clauses.map((c) => coverage(stems, c.text));
  const best = cov.indexOf(Math.max(...cov));
  if (cov[best] < 0.34 || !OBLIGATION.test(clauses[best].text)) return [];
  const out: string[] = [];
  clauses.forEach((c, i) => {
    if (i === best || cov[i] >= 0.34) return;
    const body = c.text.replace(SHARED_LEAD, '').trim();
    if (!body || !OBLIGATION.test(body) || CONDITION_START.test(body) || EXPLICIT_LIMIT.test(body)) return;
    out.push(body);
  });
  return out;
}
const withoutTexts = (text: string, parts: string[]): string => parts.reduce((t, p) => t.split(p).join(' '), text);

/**
 * The contexts of a supported verdict (4.0.0). The claim's values and the restrictions on them
 * are read from ONE sentence: the cited sentence that shares most of the claim's content (ties:
 * the one stating a value the claim states, then the span the model marked as support, then
 * the first). The other cited sentences lend only restrictions that carry no value, or a time
 * window when the claim states none: a window in another sentence ("goes live within 7 days")
 * is another fact's window, not a different value for this one. A span the model marked
 * "conflicts" under a supported verdict is a mislabeled citation when it covers the claim.
 */
function selectContexts(located: Located[], claim: string): { primary: { text: string; first: Provenance['context'] }; secondary: string[]; secondaryAt: { text: string; source_id: string; req?: string | null; primaryReq?: string | null }[]; quotes: string } {
  const stems = contentStems(claim);
  const claimValues = extractQuantities(claim).filter((q) => q.dimension !== 'plain');
  const rank = (role: Span['role']) => (role === 'supports' ? 0 : role === 'qualifies' ? 1 : 2);
  const pool = located.filter((l) => l.span.role !== 'conflicts' || coverage(stems, l.span.quote) >= 0.5);
  const scored = pool.map((l, i) => {
    const ctx = narrowedContext(l.source, l.span, claim);
    const req = rulesNext() ? requirementAt(l.source.text, ctx.start) : null;
    const cov = coverage(stems, ctx.text);
    const matched = extractQuantities(ctx.text).filter((q) => claimValues.some((cq) => compareQuantities(cq, q) === 'equal')).length;
    return { l, i, ctx, cov, matched, req };
  });
  scored.sort((a, b) => b.cov - a.cov || b.matched - a.matched || rank(a.l.span.role) - rank(b.l.span.role) || a.i - b.i);
  const best = scored[0];
  const seen = new Set<string>();
  const secondary: string[] = [];
  const secondaryAt: { text: string; source_id: string; req?: string | null; primaryReq?: string | null }[] = [];
  for (const s of scored) {
    const key = `${s.ctx.source_id}:${s.ctx.start}`;
    if (s === best || seen.has(key) || key === `${best.ctx.source_id}:${best.ctx.start}`) continue;
    seen.add(key);
    secondary.push(s.ctx.text);
    secondaryAt.push({ text: s.ctx.text, source_id: s.ctx.source_id, req: s.req, primaryReq: best.req });
  }
  return {
    primary: { text: best ? best.ctx.text : '', first: best ? { source_id: best.ctx.source_id, start: best.ctx.start, end: best.ctx.end } : null },
    secondary,
    secondaryAt,
    quotes: located.map((l) => l.span.quote).join('\n'),
  };
}

/**
 * rules-next: another cited sentence limits the claim only when it is about the same fact: it
 * sits in the same source (the same requirement, with requirement units) and either refers back
 * ("This does not apply to …", "Exceptions: …") or carries half of the claim's content words.
 * A neighboring requirement's condition ("shall refuse taps … only when its storage is full"
 * beside "shall continue to accept taps while offline for at least 72 hours") is another fact.
 */
const REFERS_BACK = /^\s*(?:this|these|that|those|the\s+above|such|it|they|however|but|except|exceptions?|excluding|note|unless|only)\b/i;
const EXPLICIT_LIMIT = /\b(?:only|except|excluding|excludes?|excluded|unless|limited\s+to|restricted\s+to|(?:does|do)\s+not\s+apply|not\s+applicable|not\s+eligible|ineligible|provided\s+that|subject\s+to)\b/i;
function limitsPrimary(claim: string, secondary: { text: string; source_id: string; req?: string | null; primaryReq?: string | null }, primary: Provenance['context']): boolean {
  if (REFERS_BACK.test(secondary.text)) return true;
  // Another labelled requirement in the same section (a neighboring table row, the next list
  // item) is another source for this purpose.
  const sameRequirement = !secondary.req || !secondary.primaryReq || secondary.req === secondary.primaryReq;
  if (!primary || (secondary.source_id === primary.source_id && sameRequirement)) return coverage(contentStems(claim), contentStems(secondary.text)) >= 0.5;
  // Another source limits the claim only by saying so about the claim's subject ("Refunds only apply to unopened items").
  return EXPLICIT_LIMIT.test(secondary.text) && coverage(contentStems(secondary.text), contentStems(claim)) > 0;
}

/** Rows from a secondary context worth carrying: a dropped restriction with no value, or a window when the claim has none. */
function secondaryDropped(claim: string, secondary: string[]): QualifierRow[] {
  const claimHasDuration = extractQuantities(claim).some((q) => q.dimension === 'duration_fixed' || q.dimension === 'duration_calendar' || q.dimension === 'business_days') || extractDates(claim).length > 0;
  const out: QualifierRow[] = [];
  for (const ctx of secondary) {
    for (const row of compareQualifiers(claim, ctx).dropped) {
      if (!row.source_text) continue;
      const hasValue = extractQuantities(row.source_text).some((q) => q.dimension !== 'plain') || extractDates(row.source_text).length > 0;
      if (!hasValue || !claimHasDuration) out.push({ ...row, note: `${row.note} (in another cited sentence)` });
    }
  }
  return out;
}

function contextsText(located: Located[], claim: string): { text: string; first: Provenance['context'] } {
  const parts: string[] = [];
  let first: Provenance['context'] = null;
  const seen = new Set<string>();
  for (const l of located) {
    const ctx = narrowedContext(l.source, l.span, claim);
    const key = `${ctx.source_id}:${ctx.start}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (!first) first = { source_id: ctx.source_id, start: ctx.start, end: ctx.end };
    parts.push(ctx.text);
  }
  return { text: parts.join('\n'), first };
}

function matchPenalty(spans: Span[]): number {
  return spans.reduce((p, s) => p + (s.match_type === 'punctuation_tolerant' ? 0.05 : s.match_type === 'normalized' ? 0.02 : 0), 0);
}

function base(verdict: Verdict, reason: FailureReason | null, rule: string, score: number, extra: Partial<Decision> = {}): Decision {
  return {
    verdict,
    failure_reason: reason,
    rule_id: rule,
    resolved_by: 'model',
    spans: [],
    context: null,
    qualifiers: [],
    checks: [],
    discarded_quotes: 0,
    internal_score: score,
    ...extra,
  };
}

/**
 * rules-next: does the passage list the claim's values among alternatives of the same kind
 * ("-14 LUFS (default), -23 LUFS, or off", "720p, 1080p or 4K")? Every claim value must be on
 * the list, the list must hold another value, and a claim that names the default must name the
 * value the passage marks as default.
 */
function optionListHolds(claim: string, context: string): boolean {
  const cq = extractQuantities(claim);
  if (!cq.length) return false;
  const sq = extractQuantities(context);
  for (const c of cq) {
    const hit = sq.find((s) => compareQuantities(c, s) === 'equal');
    if (!hit) return false;
    const peers = sq.filter((s) => s !== hit && compareQuantities(c, s) === 'conflict');
    if (!peers.length) return false;
    // The values must sit in one list: separated only by commas, "or", slashes and short labels.
    const lo = Math.min(hit.start, ...peers.map((p) => p.start));
    const hi = Math.max(hit.end, ...peers.map((p) => p.end));
    const between = context.slice(lo, hi);
    if (hi - lo > 160 || /[.;!?]\s|\n/.test(between)) return false;
    if (!/,|\bor\b|\//.test(between)) return false;
    if (/\bdefault(?:s|ed)?\b/i.test(claim)) {
      const near = (q: { start: number; end: number }) => /^\s*(?:[A-Za-z%°]{1,6}\s*)?[(,–—-]?\s*(?:the\s+|is\s+the\s+)?default\b/i.test(context.slice(q.end, q.end + 24)) || /\bdefaults?(?:\s+(?:is|of|to|value))?\s*[:=]?\s*$/i.test(context.slice(Math.max(0, q.start - 22), q.start));
      if (!near(hit) || peers.some(near)) return false;
    }
  }
  return true;
}

/**
 * Turn a model's adjudication into a verdict, or ask for a stronger tier.
 * `tier` is the tier that produced this adjudication.
 */
export function decideWithModel(
  claimRaw: string,
  sources: HashedSource[],
  adj: Adjudication,
  tier: Tier,
  facts: CodeFacts = codeFacts(claimRaw, sources),
): Decision {
  const { located, discarded } = locateEvidence(adj, sources);
  // A claim naming the cited document by its own number reads as "this AD" against that document (7.0.0).
  const claim = readOwnDocumentNumbers(stripMarkers(claimRaw), [...new Set(located.map((l) => l.source))].flatMap((s) => ownDocumentNumbers(s)));
  const checks: DeterministicCheck[] = [];
  if (facts.arithmetic) checks.push(facts.arithmetic);
  if (discarded) checks.push({ kind: 'span_match', result: 'fail', detail: `${discarded} model-proposed quote(s) not found in the source and discarded` });
  const strong = tier === 'strong';
  const penalty = (strong ? 0.12 : 0) + Math.min(0.15, discarded * 0.05);
  const escalateOr = (reason: string, final: Decision): Decision => (strong ? final : { ...final, escalate: reason });
  const proposed: ProposedQualifier[] = (adj.source_qualifiers ?? []).map((q) => ({ type: q.type, text: q.text }));

  if (adj.verdict === 'supported') {
    const supports = located.filter((l) => l.span.role !== 'conflicts');
    if (!supports.length) {
      return escalateOr('model cited support that is not in the source', base('unsupported', 'no_supporting_span', 'R-SUPPORT-QUOTE-UNVERIFIED', 0.7 - penalty, { checks, discarded_quotes: discarded }));
    }
    const conflicts = located.filter((l) => l.span.role === 'conflicts');
    const chosen = selectContexts(located, claim);
    const ctx = chosen.primary.text;
    const first = chosen.primary.first;
    // rules-next: a model-proposed qualifier counts only where it limits this claim: in the
    // passage about it, or in another cited passage that limits it (limitsPrimary).
    const wideScope = rulesNext() ? [ctx, ...chosen.secondaryAt.filter((x) => limitsPrimary(claim, x, first)).map((x) => x.text)].join('\n') : chosen.quotes;
    // 13.0.0: another requirement of the same sentence ("the item must be unused …, and you must include the order
    // number") is a sibling of the claim's requirement, not a condition on it: its words are no qualifier of this claim.
    const siblings = siblingRequirements(ctx, claim);
    const ownCtx = withoutTexts(ctx, siblings);
    const proposalScope = withoutTexts(wideScope, siblings);
    const cmp = compareQualifiers(claim, ownCtx, proposed.filter((q) => !siblings.some((x) => x.includes(q.text)) || ownCtx.includes(q.text)), proposalScope);
    const extra = rulesNext()
      ? secondaryDropped(claim, chosen.secondaryAt.filter((x) => limitsPrimary(claim, x, chosen.primary.first)).map((x) => x.text))
      : secondaryDropped(claim, chosen.secondary);
    if (extra.length) {
      cmp.rows.push(...extra);
      cmp.dropped.push(...extra);
    }
    // A part or model number one or two characters off the one the cited evidence states is a different value (7.0.0).
    for (const lk of lookalikeCodes(claim, supports.map((l) => contextOf(l.source, l.span).text).join('\n'))) {
      const row: QualifierRow = { type: 'quantity', claim_text: lk.claim, source_text: lk.source, status: 'contradicted', material: true, note: 'different part, model or document number', proposed_by: 'code' };
      cmp.rows.push(row);
      cmp.contradicted.push(row);
    }
    const spans = [...supports, ...conflicts].map((l) => l.span);
    checks.push({ kind: 'span_match', result: 'pass', detail: `${supports.length} supporting quote(s) located in source` });
    // Code found a passage that contradicts this sentence outright.
    if (facts.templateConflicts.length && !facts.templateSupports.length && !facts.whole) {
      const c = facts.templateConflicts[0];
      const modal = c.kind === 'modality';
      return escalateOr(modal ? 'code found the claim firmer than its source' : 'code found a passage that contradicts the claim', {
        ...(modal
          ? base('unsupported', 'qualifier_loss', 'R-TEMPLATE-MODALITY-OVERRIDES-MODEL', 0.85 - penalty)
          : base('contradicted', conflictReason(c.kind), 'R-TEMPLATE-OVERRIDES-MODEL', 0.85 - penalty)),
        resolved_by: 'model',
        spans: [...spans, asSpan(c.source, c.start, c.end, 'conflicts')],
        context: first,
        qualifiers: cmp.rows,
        checks: [...checks, { kind: checkKind(c.kind), result: 'fail', detail: c.detail }],
        discarded_quotes: discarded,
      });
    }
    if (rulesNext()) {
      const changed = changedFromTo(claim, located);
      if (changed) {
        checks.push({ kind: 'recency', result: 'fail', detail: `the sources record the value as changed from ${changed.old} to ${changed.current}; the claim states the old value` });
        return { ...base('contradicted', 'superseded', 'R-CHANGED-FROM-TO', 0.84 - penalty), spans: spans.map((sp) => ({ ...sp, role: 'conflicts' as const })), context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
      }
    }
    return finishSupport(claim, sources, adj, cmp, spans, first, checks, discarded, tier, penalty, located);
  }

  if (adj.verdict === 'contradicted') {
    const conflicts = located.filter((l) => l.span.role === 'conflicts' || l.span.role === 'supports');
    /**
     * A contradiction decides nothing unless it has a passage of its own (10.1.0, the owner's brief of
     * 2026-12-02 after a design partner's V05 rerun). Where the claim's values are stated word for word in a
     * passage, that passage is checkable evidence; a contradiction that quotes nothing in the sources,
     * or quotes only the very passage that states the claim, cannot outrank it.
     *
     *   - contradiction unverified, claim's values stated in a passage → the passage decides, through
     *     the same support checks as any other (a dropped condition still downgrades it).
     *   - the only quoted passage IS the claim's passage → the same, and the check says so.
     *   - both verified, and they are different passages → conflicting sources, with both named.
     */
    const valueSupport = valueVerbatimSupport(claim, sources);
    if (valueSupport) {
      const overlaps = (l: Located) => l.source.id === valueSupport.source.id && l.span.start < valueSupport.end && l.span.end > valueSupport.start;
      const rival = conflicts.filter((l) => !overlaps(l));
      if (!rival.length) {
        checks.push({
          kind: 'span_match',
          result: 'pass',
          detail: conflicts.length
            ? `the claim's values are stated in ${valueSupport.source.id}, in the passage the contradiction quotes; a contradiction quoting the claim's own passage does not outrank it`
            : `the claim's values are stated in ${valueSupport.source.id} word for word; the contradiction quotes no passage in the sources, so it does not outrank them`,
        });
        return supportFromPassage(claim, sources, adj, valueSupport, proposed, facts, checks, discarded, tier, penalty, 'R-VALUE-VERBATIM-OVER-UNVERIFIED-CONTRADICTION');
      }
      const rivalSpans = rival.map((l) => ({ ...l.span, role: 'conflicts' as const }));
      checks.push({ kind: 'span_match', result: 'fail', detail: `the claim's values are stated in ${valueSupport.source.id}, and ${rival.length === 1 ? 'another passage states otherwise' : 'other passages state otherwise'}: both are quoted, and a reader decides which governs` });
      return {
        ...base('unverifiable', 'conflicting_sources', 'R-VALUE-VERBATIM-RIVAL-PASSAGE', 0.7 - penalty),
        spans: [asSpan(valueSupport.source, valueSupport.start, valueSupport.end, 'supports'), ...rivalSpans].slice(0, 3),
        context: { source_id: valueSupport.source.id, start: valueSupport.start, end: valueSupport.end },
        qualifiers: compareQualifiers(claim, contextsText(rival, claim).text, proposed).rows,
        checks,
        discarded_quotes: discarded,
      };
    }
    if (!conflicts.length) {
      return escalateOr('model cited a contradiction that is not in the source', base('unsupported', 'unverified_contradiction', 'R-CONTRADICTION-QUOTE-UNVERIFIED', 0.68 - penalty, { checks, discarded_quotes: discarded }));
    }
    const spans = conflicts.map((l) => ({ ...l.span, role: 'conflicts' as const }));
    const { text: ctx, first } = contextsText(conflicts, claim);
    const cmp = compareQualifiers(claim, ctx, proposed);
    const valueConflict = cmp.contradicted.find((r) => isValueRow(r));
    const template = facts.templateConflicts[0];
    if (rulesNext()) {
      const changed = changedFromTo(claim, located);
      if (changed) {
        checks.push({ kind: 'recency', result: 'fail', detail: `the sources record the value as changed from ${changed.old} to ${changed.current}; the claim states the old value` });
        return { ...base('contradicted', 'superseded', 'R-CHANGED-FROM-TO', 0.86 - penalty), spans, context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
      }
    }
    // A newer passage supersedes an older one the claim follows.
    if (adj.conflict_type === 'superseded' || conflicts.length && located.some((l) => l.span.role === 'supports')) {
      const involved = [...new Set(located.map((l) => l.source))];
      if (involved.length >= 2) {
        const gov = governingSource(involved.map(sourceRecency));
        checks.push(gov.check);
        if (gov.source_id && conflicts.some((c) => c.source.id === gov.source_id && c.span.role === 'conflicts')) {
          return { ...base('contradicted', 'superseded', 'R-MODEL-SUPERSEDED', 0.82 - penalty), spans, context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
        }
        if (!gov.source_id) {
          return { ...base('unverifiable', 'conflicting_sources', 'R-MODEL-CONFLICTING-SOURCES', 0.72 - penalty), spans: located.map((l) => l.span), context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
        }
      }
    }
    if (template) {
      checks.push({ kind: template.kind === 'date' ? 'date' : template.kind === 'number' ? 'number' : 'negation', result: 'fail', detail: template.detail });
      return { ...base('contradicted', conflictReason(template.kind), 'R-MODEL-CONTRADICTED-CODE-CONFIRMED', 0.9 - penalty), spans, context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
    }
    if (valueConflict) {
      checks.push({ kind: valueConflict.type === 'date' ? 'date' : 'number', result: 'fail', detail: `claim ${valueConflict.claim_text ?? ''} vs source ${valueConflict.source_text ?? ''}`.trim() });
      return {
        ...base('contradicted', valueConflict.type === 'date' ? 'date_mismatch' : 'number_mismatch', 'R-MODEL-CONTRADICTED-CODE-CONFIRMED', 0.86 - penalty - matchPenalty(spans)),
        spans,
        context: first,
        qualifiers: cmp.rows,
        checks,
        discarded_quotes: discarded,
      };
    }
    // Code sees the claim's values preserved and no qualifier conflict: the
    // model's contradiction is about meaning code cannot check (an entity, a
    // condition, a negation in other words).
    const valuesAllMatch = cmp.unmatchedValues === 0 && cmp.matchedValues > 0 && !cmp.dropped.length && !cmp.ambiguous.length;
    // rules-next: the cited passage lists the claim's value among alternatives ("-14 LUFS
    // (default), -23 LUFS, or off"); another option on the list is not a contradiction. The
    // passage is then judged as support, by the same checks as any support.
    if (rulesNext() && cmp.unmatchedValues === 0 && cmp.matchedValues > 0 && optionListHolds(claim, ctx)) {
      const supports = conflicts.map((l) => ({ ...l, span: { ...l.span, role: 'supports' as const } }));
      checks.push({ kind: 'number', result: 'pass', detail: 'the passage lists the claim\'s value among alternatives; another listed option is not a contradiction' });
      const scmp = compareQualifiers(claim, ctx, proposed);
      return finishSupport(claim, sources, adj, scmp, supports.map((l) => l.span), first, checks, discarded, tier, penalty, supports);
    }
    if (valuesAllMatch && !strong) {
      return { ...base('contradicted', 'condition_mismatch', 'R-MODEL-CONTRADICTED', 0.7 - penalty), spans, context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded, escalate: 'code finds the cited span consistent with the claim' };
    }
    const reason: FailureReason =
      adj.conflict_type === 'entity'
        ? 'entity_mismatch'
        : adj.conflict_type === 'negation'
          ? 'negation'
          : adj.conflict_type === 'date'
            ? 'date_mismatch'
            : adj.conflict_type === 'number'
              ? 'number_mismatch'
              : 'condition_mismatch';
    return { ...base('contradicted', reason, 'R-MODEL-CONTRADICTED-SPAN-VERIFIED', 0.78 - penalty - matchPenalty(spans)), spans, context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
  }

  if (adj.verdict === 'unverifiable') {
    if (adj.unverifiable_reason === 'comparative' || adj.unverifiable_reason === 'out_of_scope') {
      return { ...base('unverifiable', adj.unverifiable_reason, 'R-MODEL-UNVERIFIABLE-SCOPE', 0.72 - penalty), checks, discarded_quotes: discarded };
    }
    if (adj.unverifiable_reason === 'conflicting_sources') {
      const bySource = new Set(located.map((l) => l.source.id));
      if (bySource.size >= 2) {
        // Passages that state no differing value, date or polarity agree; a fact phrased twice
        // is not a conflict (3.0.0). The claim is then judged against them as support.
        if (passagesAgree(located)) {
          const supports = located.map((l) => ({ ...l, span: { ...l.span, role: 'supports' as const } }));
          const { text: ctx, first } = contextsText(supports, claim);
          const cmp = compareQualifiers(claim, ctx, proposed);
          checks.push({ kind: 'qualifiers', result: 'pass', detail: `the ${bySource.size} passages the model called conflicting state no differing value, date or polarity: treated as agreement` });
          return finishSupport(claim, sources, adj, cmp, supports.map((l) => l.span), first, checks, discarded, tier, penalty + 0.1, supports);
        }
        const involved = sources.filter((s) => bySource.has(s.id));
        const gov = governingSource(involved.map(sourceRecency));
        checks.push(gov.check);
        if (gov.source_id) {
          // One passage governs: judge the claim against it alone.
          const governing = located.filter((l) => l.source.id === gov.source_id);
          const { text: ctx, first } = contextsText(governing, claim);
          const cmp = compareQualifiers(claim, ctx, proposed);
          const conflictRow = cmp.contradicted.find((r) => isValueRow(r));
          if (conflictRow) {
            return { ...base('contradicted', 'superseded', 'R-GOVERNING-SOURCE-CONTRADICTS', 0.8 - penalty), spans: located.map((l) => l.span), context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded };
          }
          return escalateOr('passages conflict; the governing passage needs a fresh judgement', { ...base('unverifiable', 'conflicting_sources', 'R-MODEL-CONFLICTING-SOURCES', 0.7 - penalty), spans: located.map((l) => l.span), context: first, qualifiers: cmp.rows, checks, discarded_quotes: discarded });
        }
        return { ...base('unverifiable', 'conflicting_sources', 'R-MODEL-CONFLICTING-SOURCES', 0.75 - penalty), spans: located.map((l) => l.span), checks, discarded_quotes: discarded };
      }
      return escalateOr('model reported conflicting passages that could not be located', base('unverifiable', 'model_abstained', 'R-MODEL-ABSTAINED', 0.6 - penalty, { checks, discarded_quotes: discarded }));
    }
    return escalateOr('model could not decide', base('unverifiable', 'model_abstained', 'R-MODEL-ABSTAINED', 0.6 - penalty, { checks, discarded_quotes: discarded }));
  }

  // unsupported
  const qualifying = located.filter((l) => l.span.role !== 'conflicts');
  /**
   * 12.0.0 (the owner's brief of 2026-12-02, item 2): a model that says a claim is not in the sources
   * and quotes nothing is no better evidence than a contradiction that quotes nothing. Where code's
   * own six-test search finds the one passage that states the claim's values, that passage decides,
   * through the same support checks as any other — including the scope test, the dropped condition and
   * the supersession guard above, so nothing is released that a quoted passage would not have been.
   */
  if (!qualifying.length) {
    const valueSupport = valueVerbatimSupport(claim, sources);
    if (valueSupport) {
      checks.push({ kind: 'span_match', result: 'pass', detail: `the claim's values are stated in ${valueSupport.source.id} word for word; the model quotes no passage in the sources for saying they are not there` });
      return supportFromPassage(claim, sources, adj, valueSupport, proposed, facts, checks, discarded, tier, penalty, 'R-VALUE-VERBATIM-OVER-UNQUOTED-ABSENCE');
    }
  }
  if (qualifying.length) {
    let { text: ctx, first } = contextsText(qualifying, claim);
    if (rulesNext() && qualifying.length > 1) {
      // rules-next: as for support, the passage about the claim decides; another cited passage
      // lends a condition only when it is about the same fact (limitsPrimary).
      const chosen = selectContexts(qualifying, claim);
      first = chosen.primary.first;
      ctx = [chosen.primary.text, ...chosen.secondaryAt.filter((x) => limitsPrimary(claim, x, chosen.primary.first)).map((x) => x.text)].join('\n');
    }
    const cmp = compareQualifiers(claim, ctx, proposed);
    if (cmp.dropped.length && cmp.unmatchedValues === 0) {
      return { ...base('unsupported', 'qualifier_loss', 'R-MODEL-QUALIFIER-LOSS', 0.84 - penalty - matchPenalty(qualifying.map((q) => q.span))), spans: qualifying.map((l) => l.span), context: first, qualifiers: cmp.rows, checks: [...checks, { kind: 'qualifiers', result: 'fail', detail: `dropped: ${cmp.dropped.map((d) => d.source_text).join('; ')}` }], discarded_quotes: discarded };
    }
  }
  // A passage that matches the claim almost word for word deserves a second look.
  if (!strong && (facts.templateSupports.length || facts.bestCoverage >= 0.85)) {
    return { ...base('unsupported', 'no_supporting_span', 'R-MODEL-UNSUPPORTED', 0.6 - penalty), checks, discarded_quotes: discarded, escalate: 'a passage closely matches the claim' };
  }
  // 13.0.0: a claim is never called absent from the sources while the passage the model itself cites states most of
  // it: that is a passage a person should confirm, not a missing one. Not released either way.
  const cited = located.filter((l) => l.span.role === 'supports' && coverage(contentStems(claim), l.span.quote) >= 0.5);
  if (cited.length) {
    return {
      ...base('unverifiable', 'needs_review', 'R-MODEL-UNSUPPORTED-QUOTED', Math.min(0.55, 0.8 - penalty)),
      spans: located.map((l) => l.span),
      checks: [...checks, { kind: 'span_match', result: 'inconclusive', detail: 'the model called this not in the sources, but the passage it cites states most of it: a person should confirm' }],
      discarded_quotes: discarded,
    };
  }
  return { ...base('unsupported', 'no_supporting_span', 'R-MODEL-UNSUPPORTED', 0.8 - penalty), spans: located.map((l) => l.span), checks, discarded_quotes: discarded };
}

/**
 * Do the located passages disagree about this fact? Each pair is compared the way a claim is
 * compared with its context: a differing value or date, or opposite polarity over shared
 * content, is a disagreement. Anything else (the same fact in other words, a detail one
 * passage adds) is agreement.
 */
export function passagesAgree(located: Located[]): boolean {
  for (let i = 0; i < located.length; i++) {
    for (let j = i + 1; j < located.length; j++) {
      const a = located[i].span.quote;
      const b = located[j].span.quote;
      const cmp = compareQualifiers(a, b);
      if (cmp.contradicted.some((r) => isValueRow(r) || r.type === 'quantity' || r.type === 'date')) return false;
      const shared = coverage(contentStems(a), contentStems(b)) >= 0.5 || coverage(contentStems(b), contentStems(a)) >= 0.5;
      if (shared && polarityCount(a) % 2 !== polarityCount(b) % 2) return false;
    }
  }
  return true;
}

/**
 * rules-next: a sentence elsewhere in the sources about the same thing (80% of the claim's words
 * other than its figure) that states a different figure of the same kind and not the claim's.
 * Only claims with a single figure or date: with more, a differing figure usually names a
 * different case ("Zone 2" beside "Zone 1").
 */
const RELATION_PAIRS: [RegExp, RegExp][] = [
  [/\bbefore\b/i, /\bafter\b/i],
  [/\b(?:earlier|earliest)\b/i, /\b(?:later|latest)\b/i],
  [/\bless\b|\bfewer\b|\bbelow\b|\bunder\b|\bminimum\b|\bat least\b/i, /\bmore\b|\babove\b|\bover\b|\bexceed\w*|\bmaximum\b|\bat most\b/i],
  [/\b(?:start|starts|begin|begins|opens?)\b/i, /\b(?:end|ends|close|closes|expires?)\b/i],
  [/\bno\s+(?:earlier|sooner)\s+than\b|\bnot\s+(?:earlier|sooner)\s+than\b|\bat\s+least\b|\bminimum\b/i, /\bwithin\b|\bno\s+later\s+than\b|\bnot\s+later\s+than\b|\bat\s+most\b|\bup\s+to\b/i],
];
function rivalPassage(claim: string, sources: HashedSource[], support: Span[]): { source: HashedSource; start: number; end: number; value: string; claimValue: string } | null {
  const cDates = extractDates(claim);
  const cq = extractQuantities(claim, cDates).filter((q) => q.bound !== 'range_high');
  if (cq.length + cDates.length !== 1) return null;
  let bare = claim;
  for (const v of [...cq, ...cDates].sort((a, b) => b.start - a.start)) bare = bare.slice(0, v.start) + ' ' + bare.slice(v.end);
  const stems = contentStems(bare);
  if (stems.length < 3) return null;
  for (const src of sources) {
    for (const r of splitSentences(src.text)) {
      if (support.some((sp) => sp.source_id === src.id && sp.start < r.end && r.start < sp.end)) continue;
      if (coverage(stems, r.text) < 0.8) continue;
      // …and is mostly about the claim's subject itself, not a longer provision that mentions it,
      // and does not state the opposite relation ("not more than 30 days after" beside "not less
      // than fifteen days before" is another rule).
      if (coverage(contentStems(r.text.replace(/\d[\d,.]*/g, ' ')), stems) < 0.6) continue;
      if (RELATION_PAIRS.some(([a, b]) => (a.test(bare) && b.test(r.text) && !a.test(r.text)) || (b.test(bare) && a.test(r.text) && !b.test(r.text)))) continue;
      const sDates = extractDates(r.text);
      if (cq.length) {
        const sameBound = (a: string, b: string) => a === b || a === 'exact' || b === 'exact' || a.startsWith('range') || b.startsWith('range');
        const sq = extractQuantities(r.text, sDates).filter((q) => compareQuantities(cq[0], q) !== 'incomparable' && sameBound(cq[0].bound, q.bound));
        if (sq.length && !sq.some((q) => compareQuantities(cq[0], q) === 'equal')) return { source: src, start: r.start, end: r.end, value: sq[0].raw, claimValue: cq[0].raw };
      } else {
        const same = sDates.filter((d) => compareDates(cDates[0], d) !== 'claim_more_precise');
        if (same.length && !same.some((d) => ['equal', 'claim_less_precise'].includes(compareDates(cDates[0], d)))) return { source: src, start: r.start, end: r.end, value: same[0].raw, claimValue: cDates[0].raw };
      }
    }
  }
  return null;
}

/**
 * rules-next: a passage that records a change ("raised from 24 to 72 hours", "tightened from
 * 500 ms to 400 ms", "changed from $10 to $12") says the first value is the old one. A claim
 * that states the old value follows a superseded figure.
 */
const CHANGED_FROM_TO = /\b(?:raised|increased|reduced|decreased|lowered|changed|tightened|relaxed|extended|shortened|moved|updated|cut|bumped|revised|amended)\s+(?:[\w'-]+\s+){0,3}?from\s+(\S+(?:\s+\S+){0,2}?)\s+to\s+(\S+(?:\s+[^\s,.;)]+){0,2})/gi;
function changedFromTo(claim: string, located: Located[]): { span: Located; old: string; current: string } | null {
  const cq = extractQuantities(claim);
  if (!cq.length) return null;
  let bare = claim;
  for (const v of [...cq].sort((a, b) => b.start - a.start)) bare = bare.slice(0, v.start) + ' ' + bare.slice(v.end);
  const stems = contentStems(bare);
  const reqOf = (x: Located) => sourceLocator(x.source).req ?? requirementAt(x.source.text, x.span.start);
  for (const l of located) {
    const ctx = contextOf(l.source, l.span).text;
    if (!CHANGED_FROM_TO.test(ctx)) continue;
    CHANGED_FROM_TO.lastIndex = 0;
    // The record must be about the claim's own fact: it names the requirement of the passage
    // that states the claim, or (with no requirement IDs) shares half the claim's words.
    // "Harbor Card limit tightened from 500 ms to 400 ms (REQ-PERF-002)" is not about
    // REQ-PERF-001's 500 ms for any medium.
    const others = located.filter((x) => x !== l);
    const primary = others.sort((a, b) => coverage(stems, contextOf(b.source, b.span).text) - coverage(stems, contextOf(a.source, a.span).text))[0];
    const named = requirementIds(ctx);
    const primaryReq = primary ? reqOf(primary) : null;
    const about = named.length && primaryReq ? named.includes(primaryReq) : coverage(stems, ctx) >= 0.5;
    if (!about) continue;
    for (const m of ctx.matchAll(CHANGED_FROM_TO)) {
      const from = extractQuantities(m[1]);
      const to = extractQuantities(m[2]);
      // "from 24 to 72 hours": the unit may be written once, after the second figure.
      const unit = to.length && to[0].dimension !== 'plain' ? to[0].raw.replace(/^[\s\d.,$€£−-]+/, '') : '';
      const fromUnit = from.length && from[0].dimension === 'plain' && unit ? extractQuantities(`${from[0].raw} ${unit}`) : from;
      if (!fromUnit.length || !to.length) continue;
      if (cq.some((c) => compareQuantities(c, fromUnit[0]) === 'equal') && !cq.some((c) => compareQuantities(c, to[0]) === 'equal')) return { span: l, old: m[1], current: m[2] };
    }
  }
  return null;
}

/** rules-next: headings that scope what follows as absent. */
const ABSENCE_HEADING = /\b(?:out\s+of\s+scope|not\s+in\s+scope|outside\s+(?:the\s+)?scope|non-?goals?|not\s+supported|unsupported|exclusions?|excluded|limitations?|not\s+included|will\s+not|won't|deferred|future\s+(?:work|releases?))\b/i;
function absenceHeading(source: HashedSource, at: number): boolean {
  if (source.title && ABSENCE_HEADING.test(source.title)) return true;
  // The nearest heading-like line above the passage: a Markdown heading, a line ending in a
  // colon, or a short line without closing punctuation.
  const before = source.text.slice(Math.max(0, at - 2_000), at);
  const lines = before.split('\n').slice(0, -1).reverse();
  for (const line of lines) {
    const t = line.trim();
    if (!t) continue;
    const heading = /^#{1,6}\s/.test(t) || /:\s*$/.test(t) || (t.split(/\s+/).length <= 8 && !/[.!?;,]$/.test(t) && !/^[-*•+]|^\d+[.)]\s|^\|/.test(t));
    if (heading) return ABSENCE_HEADING.test(t);
  }
  return false;
}

/**
 * A decision from a passage code found itself (valueVerbatimSupport), run through the same support
 * checks as a passage a model quoted: the qualifier comparison, dropped conditions, polarity and the
 * rest. Code proposes the span; the checks still decide, so a claim that drops the passage's
 * condition is still not supported.
 */
function supportFromPassage(
  claim: string,
  sources: HashedSource[],
  adj: Adjudication,
  support: ValueSupport,
  proposed: ProposedQualifier[],
  facts: CodeFacts,
  checks: DeterministicCheck[],
  discarded: number,
  tier: Tier,
  penalty: number,
  ruleId: string,
): Decision {
  const span = asSpan(support.source, support.start, support.end, 'supports');
  const located: Located[] = [{ source: support.source, span }];
  const ctx = contextOf(support.source, support);
  const cmp = compareQualifiers(claim, ctx.text, proposed);
  // A condition or exception the passage carries and the claim leaves out is still a dropped
  // condition, whatever the model made of it (10.0.0, V07).
  const d = finishSupport(claim, sources, adj, cmp, [span], { source_id: support.source.id, start: ctx.start, end: ctx.end }, checks, discarded, tier, penalty, located);
  // Where the passage states only part of the claim's sentence, the claim says more than any passage
  // does: the value is where the claim puts it, and the rest is for a reader. Never released as
  // supported on this rule (the same stance as R-VERBATIM-NO-NAMED-CONFLICT in 10.0.0).
  if (support.partial && d.verdict === 'supported') {
    return {
      ...d,
      verdict: 'unverifiable',
      failure_reason: 'needs_review',
      rule_id: `${ruleId}:PARTIAL`,
      resolved_by: 'code',
      checks: [...d.checks, { kind: 'span_match', result: 'pass', detail: "the passage states part of the claim’s sentence, not all of it; what the claim adds is for a reader to check" }],
      internal_score: Math.min(d.internal_score, 0.6),
    };
  }
  // A code-found passage never carries more weight than the model-quoted support it replaced, and
  // the rule that got here is the one reported.
  return { ...d, rule_id: d.verdict === 'supported' ? ruleId : `${ruleId}:${d.rule_id}`, resolved_by: 'code', internal_score: Math.min(d.internal_score, 0.9) };
}

function finishSupport(
  claim: string,
  sources: HashedSource[],
  adj: Adjudication,
  cmp: QualifierComparison,
  spans: Span[],
  first: Provenance['context'],
  checks: DeterministicCheck[],
  discarded: number,
  tier: Tier,
  penalty: number,
  located: Located[],
): Decision {
  const strong = tier === 'strong';
  const rows = [...cmp.rows];
  const score = 0.88 - penalty - matchPenalty(spans);

  // A model cannot confirm support across a polarity difference that code finds
  // in the quoted span itself: the span carries the claim's content words and
  // negates them where the claim does not, or the reverse ("Monthly plans are
  // refundable" quoted as support from "Monthly plans are not refundable").
  // Code cannot be sure which predicate the negation applies to, so this is not
  // a contradiction, but it is not support either, and no tier may overrule it.
  const claimStemsForPolarity = contentStems(claim);
  // Read on the cited sentence about the claim, not on a quote that runs into the next sentence (4.0.0).
  const flipped = located
    .filter((l) => l.span.role !== 'conflicts')
    .map((l) => (rulesNext() ? claimClause(narrowedContext(l.source, l.span, claim), claim) : narrowedContext(l.source, l.span, claim).text))
    .find((t) => polarityCount(t) % 2 !== polarityCount(claim) % 2 && coverage(claimStemsForPolarity, contentStems(t)) >= 0.8);
  // rules-next: an absence claim cited to an item under an "Out of scope" heading takes its
  // negation from the heading; the item itself is not a polarity flip.
  const flippedNext =
    flipped && rulesNext() && polarityCount(claim) % 2 === 1
      ? located.filter((l) => l.span.role !== 'conflicts').every((l) => absenceHeading(l.source, l.span.start))
        ? undefined
        : flipped
      : flipped;
  if (flippedNext) {
    checks.push({ kind: 'negation', result: 'fail', detail: 'the quoted support negates the claim (or the claim negates it); a model cannot confirm support across that' });
    return { ...base('unsupported', 'unverified_contradiction', 'R-SUPPORT-POLARITY-CONFLICT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
  }

  // rules-next: a claim that something is absent ("The app does not export GIFs", "there is no
  // offline mode") is supported only by a passage that says so: the cited sentence carries the
  // negation (or an exclusive "only"), or sits under a heading that scopes it ("Out of scope",
  // "Not supported", "Limitations"). A passage that merely mentions the thing does not show its
  // absence; a person must look.
  if (rulesNext() && polarityCount(claim) % 2 === 1) {
    const support = located.filter((l) => l.span.role !== 'conflicts');
    const shows = support.some((l) => {
      const t = narrowedContext(l.source, l.span, claim).text;
      return polarityCount(t) > 0 || /\b(?:only|exclusively|solely|free|none)\b/i.test(t) || absenceHeading(l.source, l.span.start);
    });
    if (!shows) {
      checks.push({ kind: 'negation', result: 'inconclusive', detail: 'the claim says something is absent, but the cited passage does not state the absence and no heading scopes it out' });
      return { ...base('unverifiable', 'needs_review', 'R-NEGATION-EVIDENCE-MISSING', Math.min(score, 0.6)), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
    }
  }

  // The cited text must be about the claim. A real sentence that shares almost
  // nothing with the claim (an injected instruction, an unrelated line) is not
  // support, whatever the model says.
  const supportText = located.filter((l) => l.span.role !== 'conflicts').map((l) => contextOf(l.source, l.span).text).join('\n');
  const relevance = coverage(contentStems(claim), contentStems(supportText));
  if (relevance < (strong ? 0.2 : 0.3)) {
    checks.push({ kind: 'span_match', result: 'fail', detail: `cited support shares ${Math.round(relevance * 100)}% of the claim's content words` });
    return strong
      ? { ...base('unsupported', 'no_supporting_span', 'R-SUPPORT-NOT-RELEVANT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded }
      : { ...base('unsupported', 'no_supporting_span', 'R-SUPPORT-NOT-RELEVANT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded, escalate: 'cited support does not appear to be about the claim' };
  }

  if (cmp.dropped.length) {
    checks.push({ kind: 'qualifiers', result: 'fail', detail: `dropped: ${cmp.dropped.map((d) => d.source_text).join('; ')}` });
    return { ...base('unsupported', 'qualifier_loss', 'R-QUALIFIER-LOSS', score - 0.02), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
  }

  // 12.0.0 (the owner's brief of 2026-12-02, item 1): before any release, code confirms the scope.
  // The cited passage may not narrow the claim, the claim may not drop a condition the passage
  // carries, and a newer passage elsewhere may not be replacing the one cited. These are the three
  // tests the value-passage rule of 11.0.0 passes before it reads support; a model saying "supported"
  // does not excuse a claim from them.
  const supportSpans = located.filter((l) => l.span.role !== 'conflicts');
  if (supportSpans.length) {
    const narrowing = supportSpans
      .map((l) => ({ l, missing: narrowingWords(claim, spanSentences(l.source, l.span)) }))
      .find((x) => x.missing);
    if (narrowing?.missing) {
      checks.push({ kind: 'qualifiers', result: 'fail', detail: `the cited passage in ${narrowing.l.source.id} says what the claim does not (${narrowing.missing.slice(0, 6).join(', ')}): it is about a narrower case than the claim` });
      return { ...base('unsupported', 'qualifier_loss', 'R-SUPPORT-SCOPE-NARROWED', score - 0.02), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
    }
    // Only a condition the CITED passage carries. A condition in another requirement of the same
    // document is that requirement's, and a claim supported by a passage without it keeps its
    // support (10.0.0).
    const cited = droppedConditionIn(claim, sources);
    const dropped = cited && supportSpans.some((l) => l.source.id === cited.source.id && l.span.start < cited.end && l.span.end > cited.start) ? cited : null;
    if (dropped) {
      checks.push({ kind: 'qualifiers', result: 'fail', detail: `dropped: ${dropped.clause}` });
      return {
        ...base('unsupported', 'qualifier_loss', 'R-SUPPORT-DROPPED-CONDITION', score - 0.02),
        spans,
        context: first,
        qualifiers: [...rows, { type: 'condition' as const, status: 'dropped' as const, claim_text: null, source_text: dropped.clause, material: true, proposed_by: 'code' as const, note: 'the passage states this condition and the claim does not' }],
        checks,
        discarded_quotes: discarded,
      };
    }
    const stale = supportSpans.find((l) => supersededRisk(claim, sources, l.source));
    if (stale) {
      checks.push({ kind: 'span_match', result: 'inconclusive', detail: `a newer passage elsewhere covers this claim; whether it replaces the one cited in ${stale.source.id} is for a reader` });
      return { ...base('unverifiable', 'needs_review', 'R-SUPPORT-SUPERSEDED-RISK', Math.min(score, 0.6)), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
    }
  }

  // Values the claim states that the support context does not: try the other
  // located spans, the model's arithmetic (recomputed), and date math.
  const evidenceText = located.map((l) => contextOf(l.source, l.span).text).join('\n');
  const arith = adj.arithmetic ? recomputeArithmetic(adj.arithmetic, evidenceText, claim) : null;
  // A figure the claim says it computes ("for a total of 20 days", "so … 240,000
  // more", "$49 per month, so a full year costs $588") is derived from the
  // passages, not missing from them and not a different value for the same fact,
  // when code recomputes it from values in the cited evidence: the claim's own
  // stated computation, or the model's arithmetic where the claim carries a
  // computation cue (1.3.0). Without one the conflict stands: arithmetic cannot
  // explain away "60 days" against "30 days".
  const evidenceValues = extractQuantities(evidenceText).map((q) => q.written);
  const inEvidence = (v: number) => evidenceValues.some((e) => closeTo(e, v));
  const comp = claimComputation(claim);
  const compDerives = comp?.check.result === 'pass' && comp.operands.every(inEvidence) ? comp : null;
  const derivedValues = [
    ...(compDerives ? [compDerives.result] : []),
    ...(arith?.result === 'pass' && DERIVATION_CUE.test(claim) ? [adj.arithmetic!.result] : []),
  ];
  for (const r of rows.filter((x) => (x.status === 'ambiguous' || x.status === 'contradicted') && VALUE_TYPES.has(x.type))) {
    if (r.claim_text === null || !extractQuantities(r.claim_text).some((q) => derivedValues.some((v) => closeTo(q.written, v)))) continue;
    r.status = 'preserved';
    r.note = `${r.note}; derived from cited evidence by recomputation`;
    const ck = compDerives ? compDerives.check : arith!;
    if (!checks.includes(ck)) checks.push(ck);
  }
  const unresolvedValueRows = rows.filter((r) => r.status === 'ambiguous' && VALUE_TYPES.has(r.type));
  if (unresolvedValueRows.length) {
    const wider = compareQualifiers(claim, evidenceText, []);
    let resolved = wider.unmatchedValues === 0 && wider.matchedValues > 0;
    if (!resolved && arith) {
      if (!checks.includes(arith)) checks.push(arith);
      resolved = arith.result === 'pass';
    }
    if (!resolved) {
      const dm = dateMath(claim, evidenceText);
      if (dm) {
        checks.push(dm);
        resolved = dm.result === 'pass';
      }
    }
    if (resolved) {
      for (const r of unresolvedValueRows) {
        r.status = 'preserved';
        r.note = `${r.note}; established from cited evidence by recomputation`;
      }
    } else {
      checks.push({ kind: 'number', result: 'fail', detail: `claim value(s) not found in cited evidence: ${unresolvedValueRows.map((r) => r.claim_text).join(', ')}` });
      return strong
        ? { ...base('unsupported', 'unsupported_detail', 'R-UNSUPPORTED-DETAIL', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded }
        : { ...base('unsupported', 'unsupported_detail', 'R-UNSUPPORTED-DETAIL', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded, escalate: 'claim states a value the cited evidence does not' };
    }
  }

  const valueConflicts = cmp.contradicted.filter((r) => isValueRow(r) && r.status === 'contradicted');
  if (valueConflicts.length) {
    checks.push({ kind: 'number', result: 'fail', detail: valueConflicts.map((r) => `claim ${r.claim_text ?? '—'} vs source ${r.source_text ?? '—'}`).join('; ') });
    if (!strong) {
      return { ...base('unsupported', 'unsupported_detail', 'R-VALUE-CONFLICT-IN-SUPPORT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded, escalate: 'cited support states a different value' };
    }
    const aligned = coverage(contentStems(claim), contentStems(evidenceText)) >= 0.8;
    const r0 = valueConflicts[0];
    return aligned
      ? { ...base('contradicted', r0.type === 'date' ? 'date_mismatch' : 'number_mismatch', 'R-VALUE-CONFLICT-IN-SUPPORT', score), spans: spans.map((s) => ({ ...s, role: 'conflicts' as const })), context: first, qualifiers: rows, checks, discarded_quotes: discarded }
      : { ...base('unsupported', 'unsupported_detail', 'R-VALUE-CONFLICT-IN-SUPPORT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded };
  }
  const otherConflicts = cmp.contradicted.filter((r) => !isValueRow(r));
  if (otherConflicts.length) {
    return strong
      ? { ...base('unsupported', 'qualifier_loss', 'R-QUALIFIER-CONFLICT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded }
      : { ...base('unsupported', 'qualifier_loss', 'R-QUALIFIER-CONFLICT', score), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded, escalate: 'a qualifier in the cited support differs from the claim' };
  }

  // Remaining ambiguity (entity, polarity, modality, a qualifier the claim adds):
  // code cannot decide; require the strong tier's judgment before "supported".
  const softAmbiguous = rows.filter((r) => r.status === 'ambiguous' && r.material);
  if (softAmbiguous.length && !strong) {
    return { ...base('supported', null, 'R-MODEL-SUPPORTED-PENDING', score - 0.1), spans, context: first, qualifiers: rows, checks, discarded_quotes: discarded, escalate: `code could not confirm: ${softAmbiguous.map((r) => r.type).join(', ')}` };
  }
  for (const r of softAmbiguous) {
    r.status = 'preserved';
    r.note = `${r.note}; judged preserved by the strong-tier model (code could not decide)`;
  }
  // rules-next: another passage about the same thing states a different value. The cited support
  // does not settle the claim while the sources disagree.
  if (rulesNext()) {
    const rival = rivalPassage(claim, sources, spans);
    if (rival) {
      checks.push({ kind: 'number', result: 'fail', detail: `another passage states ${rival.value} where the claim and its cited support state ${rival.claimValue}` });
      return {
        ...base('unverifiable', 'conflicting_sources', 'R-RIVAL-PASSAGE', Math.min(score, 0.7)),
        spans: [...spans, asSpan(rival.source, rival.start, rival.end, 'conflicts')],
        context: first,
        qualifiers: rows,
        checks,
        discarded_quotes: discarded,
      };
    }
  }
  checks.push({ kind: 'qualifiers', result: 'pass', detail: 'no material qualifier dropped or contradicted' });
  return {
    ...base('supported', null, softAmbiguous.length ? 'R-MODEL-SUPPORTED-STRONG-CONFIRMED' : 'R-MODEL-SUPPORTED-VERIFIED', score - softAmbiguous.length * 0.04),
    spans,
    context: first,
    qualifiers: rows,
    checks,
    discarded_quotes: discarded,
  };
}

/** The verdict for a claim no adjudicator could reach. */
export function unresolved(reason: 'cost_ceiling' | 'deadline' | 'provider_error', facts?: CodeFacts): Decision {
  return {
    verdict: 'unverifiable',
    failure_reason: reason,
    rule_id: reason === 'cost_ceiling' ? 'R-COST-CEILING' : reason === 'deadline' ? 'R-DEADLINE' : 'R-PROVIDER-ERROR',
    resolved_by: 'code',
    spans: [],
    context: null,
    qualifiers: [],
    checks: facts?.arithmetic ? [facts.arithmetic] : [],
    discarded_quotes: 0,
    internal_score: 0.5,
  };
}
