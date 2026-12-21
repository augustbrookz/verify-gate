/**
 * Claim handling in code: Stage 2 of extraction, the deterministic fallback
 * extractor, and the coverage net.
 *
 * Stage 1 (a model) proposes candidate atomic claims. Stage 2 is this file: it
 * rejects text that is not checkable (questions, sign-offs, meta commentary),
 * splits compound claims at clause boundaries, removes duplicates, records a
 * reason for every rejection or split, and classifies each claim.
 *
 * The coverage net closes the gap a model leaves when it skips a sentence:
 * any answer sentence carrying checkable content that no accepted claim
 * covers becomes a claim of its own. A skipped sentence would otherwise be
 * released unchecked.
 *
 * The token net (9.2.0) closes the gap a model leaves when it covers a sentence
 * but generalizes it: every number, code, date and quantity the answer states
 * must be stated by at least one claim. A claim that says "one of the listed
 * part numbers" covers its sentence and checks none of the numbers.
 */
import type { ClaimType } from './contract';
import { compareDates, compareQuantities, extractDates, extractQuantities, foldSpaces, type DateValue, type Quantity } from './numbers';
import { negationCount } from './qualifiers';
import { citedLocators, requirementIds } from './locators';
import { locateQuote } from './spans';
import { instructionList, semicolonSegments, splitSentences, withLead, type TextRange } from './sentences';
import { contentStems, coverage, words } from './text';
import { normalize } from './normalize';

export interface CandidateClaim {
  text: string;
  /** Verbatim text in the answer the claim was taken from, if the extractor gave one. */
  answer_quote?: string | null;
  claim_type?: ClaimType;
  material?: boolean;
}

export interface AcceptedClaim {
  text: string;
  claim_type: ClaimType;
  material: boolean;
  answer_start: number | null;
  answer_end: number | null;
  origin: 'model' | 'model_split' | 'fallback' | 'coverage';
}

export interface RejectedClaim {
  text: string;
  reason: 'question' | 'not_checkable' | 'too_short' | 'duplicate' | 'empty';
}

const NON_CHECKABLE =
  /^(?:hope (?:this|that) helps|let me know|feel free|i hope|thanks?(?: you)?|great question|happy to help|good luck|sure[,!.]?$|certainly[,!.]?$|of course[,!.]?$|here(?:'s| is) (?:what|a summary|an overview|the answer)|in summary[,:]?$|to summari[sz]e[,:]?$|please (?:note|contact|reach out|let)|if you have (?:any )?(?:other |more |further )?questions)/i;

const EXTERNAL_COMPARATIVE =
  /\b(?:than (?:most|many|other|others|competitors?|any other|the industry|average|similar|comparable|rival)|industry[- ](?:standard|average|leading|best)|market[- ]leading|best[- ]in[- ]class|(?:the )?(?:best|leading|top|fastest|cheapest|most popular|most reliable|most generous|most affordable)\b(?! plan| tier| option available| available)|compared (?:to|with) (?:competitors?|others?|other providers)|outperforms?|unmatched|unrivall?ed)\b/i;

/** rules-next: the comparison class may follow a few words ("lower than those charged by most other insurers"). */
export const EXTERNAL_COMPARATIVE_NEXT = /\bthan\s+(?:[\w'-]+\s+){1,4}?(?:most|many|other|others|competitors?|any other|the industry|average|similar|comparable|rivals?)\b/i;

const OUT_OF_SCOPE =
  /\b(?:will (?:always|never|continue to|remain)|forever|guarantee[sd]?\b(?! period)|is (?:the )?(?:best|right|ideal|perfect) (?:choice|option|fit)|great (?:for|value|choice)|worth (?:it|the)|easy to use|user-friendly|(?:you|customers) (?:will|would) (?:love|enjoy|prefer)|recommended for everyone|should (?:definitely|always))\b/i;

const SUBJECTS =
  /^(?:the|a|an|this|that|these|those|it|they|you|your|we|our|each|every|all|customers?|users?|members?|employees?|subscribers?|refunds?|orders?|returns?|plans?|accounts?|requests?|[A-Z][a-z]+)\b/;
const VERBISH =
  /\b(?:is|are|was|were|has|have|had|can|cannot|can't|may|must|will|won't|does|do|did|doesn't|don't|costs?|includes?|offers?|requires?|allows?|provides?|supports?|takes?|gets?|charges?|applies|apply|expires?|renews?|covers?|excludes?|receives?|qualif(?:y|ies)|accepts?|ships?|processes|processed|refunds?|lasts?|starts?|ends?|begins?|needs?|owe|owes|pays?|earns?|limits?|resets?)\b/i;

/**
 * An answer sentence the answer itself labels as advice or a disclaimer (13.0.0): "Recommendation: keep a photo of the
 * packaging", "We suggest …", "This is not legal advice." The answer does not present it as something the sources
 * state, so it is never a dropped condition or a missing passage: it is not material, and code marks it out of scope
 * without asking a model. Only explicit labels count; a "Note:" or an unlabeled imperative is checked as usual.
 */
export const ADVISORY_LABEL =
  /^\s*(?:\*\*)?(?:(?:our\s+)?recommendations?|suggestions?|tips?|advice|disclaimers?)(?:\*\*)?\s*[:\u2013\u2014]\s*|^\s*(?:we|i)\s+(?:would\s+)?(?:recommend|suggest|advise)\b|\bnot\s+(?:legal|financial|tax|medical|professional|investment)\s+advice\b|\bfor\s+(?:general\s+)?informational\s+purposes\s+only\b/i;
export const isAdvisory = (text: string): boolean => ADVISORY_LABEL.test(text);

export function classifyClaim(text: string): ClaimType {
  if (isAdvisory(text)) return 'opinion';
  if (EXTERNAL_COMPARATIVE.test(text)) return 'comparative';
  if (OUT_OF_SCOPE.test(text)) return 'opinion';
  if (/^(?:to |go to|click|tap|open|select|navigate|visit|contact|call|email|enter|choose|sign in|log in)\b/i.test(text.trim())) return 'procedural';
  if (extractDates(text).length) return 'temporal';
  if (extractQuantities(text).some((q) => q.dimension !== 'plain')) return 'numeric';
  return 'factual';
}

/** Does this text carry something a passage could support or contradict? */
export function hasCheckableContent(text: string): boolean {
  if (NON_CHECKABLE.test(text.trim())) return false;
  if (text.trim().endsWith('?')) return false;
  if (extractQuantities(text).length || extractDates(text).length) return true;
  if (negationCount(text) > 0) return true;
  // Any sentence with three or more content words is treated as checkable:
  // rejecting a real claim would release it unchecked, keeping filler only
  // costs a check that comes back unverifiable.
  return contentStems(text).length >= 3;
}

/** Split a compound claim at clause boundaries when each side stands alone. */
export function splitCompound(text: string): string[] {
  return splitCompoundParts(text).map((p) => p.text);
}

/**
 * splitCompound, with the answer words each part came from when they are one run of the answer: a list of
 * instructions ("To qualify, return …, keep …, and include …") becomes one claim per item, each with the shared
 * lead-in and nothing from the other items (13.0.0), located in the answer by the item's own words.
 */
export function splitCompoundParts(text: string): { text: string; quote: string | null }[] {
  const t = text.trim().replace(/[.!]+$/, '');
  const segments = semicolonSegments({ start: 0, end: t.length, text: t });
  const lists = segments.map((g) => instructionList(g));
  if (!lists.some((l) => l && l.items.every((it) => words(it.text).length >= 2))) return splitCompoundPlain(t).map((p) => ({ text: p, quote: null }));
  return segments.flatMap((g, i) => {
    const list = lists[i];
    if (list && list.items.every((it) => words(it.text).length >= 2)) return list.items.map((it) => ({ text: finishSentence(capitalize(withLead(list, it))), quote: it.text }));
    return splitCompoundPlain(g.text).map((p) => ({ text: capitalize(p), quote: segments.length > 1 ? g.text : null }));
  });
}

function splitCompoundPlain(t: string): string[] {
  const parts = t.split(/;\s+|,\s+(?:and|but|while|whereas)\s+|\s+(?:and also|as well as that)\s+/i);
  if (parts.length > 1 && parts.every((p) => words(p).length >= 3 && VERBISH.test(p))) {
    return parts.map((p, i) => finishSentence(i === 0 ? p : capitalize(p)));
  }
  // "X costs $10 and includes 5 GB": a shared subject with two predicates.
  const m = t.match(/^(.+?)\s+((?:is|are|costs?|includes?|offers?|requires?|allows?|provides?|supports?|takes?|charges?|covers?|has|have)\b.+?)\s+and\s+((?:is|are|costs?|includes?|offers?|requires?|allows?|provides?|supports?|takes?|charges?|covers?|has|have)\b.+)$/i);
  if (m && words(m[1]).length <= 6 && SUBJECTS.test(m[1])) {
    return [finishSentence(`${m[1]} ${m[2]}`), finishSentence(`${m[1]} ${m[3]}`)];
  }
  return [finishSentence(t)];
}

function capitalize(s: string): string {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

function finishSentence(s: string): string {
  const t = s.trim();
  return /[.!?]$/.test(t) ? t : `${t}.`;
}

function locateInAnswer(answer: string, text: string, quote?: string | null): { start: number; end: number } | null {
  for (const q of [quote, text.replace(/\.$/, '')]) {
    if (!q) continue;
    const r = locateQuote(answer, q);
    if (r.ok) return { start: r.span.start, end: r.span.end };
  }
  // Best-overlapping answer sentence.
  const stems = new Set(contentStems(text));
  let best: TextRange | null = null;
  let bestScore = 0;
  for (const s of splitSentences(answer)) {
    const sStems = contentStems(s.text);
    const hit = sStems.filter((w) => stems.has(w)).length;
    const score = hit / Math.max(1, stems.size);
    if (score > bestScore) {
      bestScore = score;
      best = s;
    }
  }
  return best && bestScore >= 0.5 ? { start: best.start, end: best.end } : null;
}

export interface Stage2Result {
  accepted: AcceptedClaim[];
  rejected: RejectedClaim[];
  splits: number;
}

export function stage2(answer: string, candidates: CandidateClaim[], origin: 'model' | 'fallback' = 'model', maxClaims = 60): Stage2Result {
  const accepted: AcceptedClaim[] = [];
  const rejected: RejectedClaim[] = [];
  const seen = new Set<string>();
  let splits = 0;
  for (const c of candidates) {
    const raw = (c.text ?? '').trim();
    if (!raw) {
      rejected.push({ text: raw, reason: 'empty' });
      continue;
    }
    if (raw.endsWith('?')) {
      rejected.push({ text: raw, reason: 'question' });
      continue;
    }
    if (!hasCheckableContent(raw)) {
      rejected.push({ text: raw, reason: words(raw).length < 3 ? 'too_short' : 'not_checkable' });
      continue;
    }
    const pieces = splitCompoundParts(raw);
    const parts = pieces.map((p) => p.text);
    if (parts.length > 1) splits += parts.length - 1;
    for (const [pi, part] of parts.entries()) {
      const key = normalize(part).toLowerCase().replace(/[^a-z0-9%$ ]/g, '');
      if (seen.has(key)) {
        rejected.push({ text: part, reason: 'duplicate' });
        continue;
      }
      if (!hasCheckableContent(part)) {
        rejected.push({ text: part, reason: 'not_checkable' });
        continue;
      }
      seen.add(key);
      const loc = locateInAnswer(answer, part, parts.length === 1 ? c.answer_quote : pieces[pi].quote);
      const type = classifyClaim(part);
      accepted.push({
        text: part,
        claim_type: type,
        material: isAdvisory(part) ? false : c.material === false && type === 'opinion' ? false : true,
        answer_start: loc?.start ?? null,
        answer_end: loc?.end ?? null,
        origin: parts.length > 1 ? 'model_split' : origin,
      });
      if (accepted.length >= maxClaims) return { accepted, rejected, splits };
    }
  }
  return { accepted, rejected, splits };
}

/** Deterministic fallback extractor: one candidate per answer sentence. */
export function fallbackCandidates(answer: string): CandidateClaim[] {
  return splitSentences(answer).map((s) => ({ text: s.text, answer_quote: s.text }));
}

/**
 * Add a claim for every answer sentence with checkable content that no
 * accepted claim covers.
 */
export function coverageNet(answer: string, accepted: AcceptedClaim[]): AcceptedClaim[] {
  const added: AcceptedClaim[] = [];
  for (const s of splitSentences(answer)) {
    if (!hasCheckableContent(s.text)) continue;
    const covered = accepted.some((c) => c.answer_start !== null && c.answer_end !== null && c.answer_start < s.end && c.answer_end > s.start);
    if (covered) continue;
    for (const part of splitCompound(s.text)) {
      if (!hasCheckableContent(part)) continue;
      const loc = locateQuote(answer, part.replace(/\.$/, ''));
      added.push({
        text: part,
        claim_type: classifyClaim(part),
        material: true,
        answer_start: loc.ok ? loc.span.start : s.start,
        answer_end: loc.ok ? loc.span.end : s.end,
        origin: 'coverage',
      });
    }
  }
  return added;
}

// --- The token net (9.2.0) ----------------------------------------------------------------------
//
// On December 2, 2026 a frozen aviation case (av3-012) changed one part number in a list of eleven and
// passed the strict rule. The extractor had written the list as "one of the listed part numbers", so no
// claim held the changed number and every judge correctly supported every claim it was shown.
//
// The invariant, in code: every exact token the answer states is stated by at least one claim.
//
//   code      letters and digits together: a part, model, serial or document code ("FW15393", "772B-60")
//   number    digits, with their separators ("1,100", "2026-18-04", "0.5")
//   date      a calendar date, read as the rules read it ("October 16, 2026")
//   quantity  a number with a unit the rules can read ("1,100 hours", "$50", "20%", "30-day")
//
// A token no claim states is put back: the clause of the answer that holds it becomes a claim, in the
// answer's own words, so the rules and the judges check it. A token that still has no claim (the claim
// limit was reached) makes the result partial, and a partial result is never released as supported.
//
// Not tokens: a question (it asserts nothing; Stage 2 rejects it too), a list marker at the start of a
// sentence ("1.", "2)"), a citation marker ("[3]"), and a pointer to the sources themselves: a
// requirement ID or a cited section number the sources carry ("per FR-082", "section 3.2.4"), or a
// source's own document number ("AD 2026-18-04"). A pointer is checked as a citation, not as a fact the
// source must state. A requirement ID or section number no source carries is a token like any other.
// A number written in words with no unit the rules can read ("two attempts") is not seen; that limit is
// stated in the rules changelog.

/** What the sources call themselves and their parts: pointers, not facts (see above). */
export interface SourceLabels {
  /** Requirement IDs the sources carry ("FR-082"). */
  requirements: Iterable<string>;
  /** Section numbers the sources sit at ("3.2.4"). */
  sections: Iterable<string>;
  /** The sources' own document numbers ("2026-18-04"). */
  documents: Iterable<string>;
}

interface LabelKeys {
  requirements: Set<string>;
  sections: Set<string>;
  documents: Set<string>;
}

const NO_LABELS: LabelKeys = { requirements: new Set(), sections: new Set(), documents: new Set() };

export interface ExactToken {
  kind: 'code' | 'number' | 'date' | 'quantity';
  /** As the answer writes it. */
  text: string;
  /** Offsets in the answer. */
  start: number;
  end: number;
}

/** Hyphens and dashes that join the parts of a code or a numeric identifier. */
const DASH = '\\-\\u2010\\u2011\\u2012\\u2013';
/** A run of letters and digits, joined by dashes, or by a dot or comma that a digit follows. */
const RUN = new RegExp(`[A-Za-z0-9]+(?:(?:[${DASH}]|[.,](?=\\d))[A-Za-z0-9]+)*`, 'g');
const DASH_RE = new RegExp(`[${DASH}]`, 'g');
const ORDINAL = /^(\d+)(?:st|nd|rd|th)$/i;

interface Run {
  kind: 'code' | 'number';
  text: string;
  start: number;
  end: number;
}

/** Every run that holds a digit: a code when it also holds a letter, a number otherwise. */
function runsIn(text: string): Run[] {
  const out: Run[] = [];
  for (const m of foldSpaces(text).matchAll(RUN)) {
    const t = m[0];
    if (!/\d/.test(t)) continue;
    const start = m.index ?? 0;
    const ordinal = ORDINAL.exec(t);
    out.push({ kind: /[A-Za-z]/.test(t) && !ordinal ? 'code' : 'number', text: ordinal ? ordinal[1] : t, start, end: start + (ordinal ? ordinal[1].length : t.length) });
  }
  return out;
}

const codeKeyOf = (t: string) => t.toUpperCase().replace(DASH_RE, '');
/** The groups of a number: "2026-18-04" is 2026, 18, 04; "1,100" is 1100. */
const groupsOf = (t: string) => t.split(DASH_RE).map((g) => g.replace(/(?<=\d),(?=\d{3}(?!\d))/g, ''));

interface ClaimTokens {
  codes: Set<string>;
  numbers: Set<string>;
  groups: Set<string>;
  dates: DateValue[];
  quantities: Quantity[];
  text: string;
}

function claimTokens(text: string): ClaimTokens {
  const codes = new Set<string>();
  const numbers = new Set<string>();
  const groups = new Set<string>();
  for (const r of runsIn(text)) {
    if (r.kind === 'code') codes.add(codeKeyOf(r.text));
    const g = groupsOf(r.text);
    if (r.kind === 'number') numbers.add(g.join('-'));
    // The digits inside a code count as stated numbers too ("30-day" states 30).
    for (const x of g) for (const d of x.match(/\d+(?:\.\d+)?/g) ?? []) groups.add(d);
    if (r.kind === 'number') for (const x of g) groups.add(x);
  }
  const dates = extractDates(text);
  return { codes, numbers, groups, dates, quantities: extractQuantities(text, dates).filter((q) => q.dimension !== 'plain'), text: foldSpaces(text).toLowerCase().replace(/\s+/g, ' ') };
}

const overlaps = (a: { start: number; end: number }, b: { start: number; end: number }) => a.start < b.end && b.start < a.end;

const labelKeysOf = (l?: SourceLabels): LabelKeys => (l ? { requirements: new Set([...l.requirements].map(codeKeyOf)), sections: new Set(l.sections), documents: new Set([...l.documents].map(codeKeyOf)) } : NO_LABELS);

/** The exact tokens of one stretch of the answer, with offsets into it. */
function tokensOf(text: string, labels: LabelKeys = NO_LABELS): { token: Omit<ExactToken, 'start' | 'end'> & { start: number; end: number }; date?: DateValue; quantity?: Quantity }[] {
  const out: { token: ExactToken; date?: DateValue; quantity?: Quantity }[] = [];
  // Pointers to the sources this stretch names: requirement IDs and cited sections the sources carry.
  const cited = labels === NO_LABELS ? null : citedLocators(text);
  const pointsAtSource = (r: Run): boolean => {
    if (!cited) return false;
    const key = codeKeyOf(r.text);
    if (labels.documents.has(key)) return true;
    if (labels.requirements.has(key) && requirementIds(r.text).length > 0) return true;
    return cited.sections.includes(r.text) && labels.sections.has(r.text);
  };
  const dates = extractDates(text);
  const quantities = extractQuantities(text, dates).filter((q) => q.dimension !== 'plain');
  for (const d of dates) out.push({ token: { kind: 'date', text: d.raw, start: d.start, end: d.end }, date: d });
  for (const q of quantities) out.push({ token: { kind: 'quantity', text: q.raw, start: q.start, end: q.end }, quantity: q });
  const taken = [...dates, ...quantities];
  const listMarker = /^\s*\(?(\d{1,3})[.)](?=\s|$)/.exec(text);
  for (const r of runsIn(text)) {
    if (taken.some((t) => overlaps(t, r))) continue;
    // "1." or "2)" opening the sentence is a list marker; "[3]" is a citation marker.
    if (listMarker && r.kind === 'number' && r.start <= listMarker[0].length && r.text === listMarker[1]) continue;
    if (r.kind === 'number' && text[r.start - 1] === '[' && text[r.end] === ']') continue;
    if (pointsAtSource(r)) continue;
    out.push({ token: { kind: r.kind, text: r.text, start: r.start, end: r.end } });
  }
  return out.sort((a, b) => a.token.start - b.token.start);
}

function stated(t: { token: Omit<ExactToken, 'start' | 'end'>; date?: DateValue; quantity?: Quantity }, c: ClaimTokens): boolean {
  const k = t.token.kind;
  if (k === 'code') return c.codes.has(codeKeyOf(t.token.text));
  if (k === 'number') {
    const g = groupsOf(t.token.text);
    // "2001-2999" is also stated by a claim that says "2001 through 2999".
    return c.numbers.has(g.join('-')) || g.every((x) => c.groups.has(x));
  }
  if (k === 'date' && t.date) {
    const d = t.date;
    if (c.dates.some((x) => ['equal', 'claim_more_precise'].includes(compareDates(x, d)))) return true;
  }
  if (k === 'quantity' && t.quantity) {
    const q = t.quantity;
    if (c.quantities.some((x) => compareQuantities(x, q) === 'equal')) return true;
  }
  // A date or quantity as written, word for word, and not as part of a longer word or number.
  const raw = foldSpaces(t.token.text).toLowerCase().replace(/\s+/g, ' ');
  for (let at = c.text.indexOf(raw); at >= 0; at = c.text.indexOf(raw, at + 1)) {
    if (!/[a-z0-9]/.test(c.text[at - 1] ?? ' ') && !/[a-z0-9]/.test(c.text[at + raw.length] ?? ' ')) return true;
  }
  return false;
}

/** The exact tokens the answer states that none of these claims states. In answer order. */
export function uncoveredTokens(answer: string, claims: Pick<AcceptedClaim, 'text'>[], sourceLabels?: SourceLabels): ExactToken[] {
  const have = claims.map((c) => claimTokens(c.text));
  const labels = labelKeysOf(sourceLabels);
  const out: ExactToken[] = [];
  for (const s of splitSentences(answer)) {
    if (s.text.trim().endsWith('?')) continue;
    for (const t of tokensOf(s.text, labels)) {
      if (have.some((c) => stated(t, c))) continue;
      out.push({ ...t.token, start: s.start + t.token.start, end: s.start + t.token.end });
    }
  }
  return out;
}

export interface TokenNetResult {
  /** The claims to check: the ones given, with a generalizing claim replaced by its repaired form, plus any added. */
  claims: AcceptedClaim[];
  /** The tokens no claim stated before they were put back. */
  dropped: ExactToken[];
  /** Claims that had the answer's own words put back into them. */
  spliced: number;
  /** Claims added because no claim could take the words. */
  added: number;
}

interface Word {
  key: string;
  start: number;
  end: number;
}

const wordsAt = (text: string): Word[] => [...foldSpaces(text).matchAll(/[A-Za-z0-9]+(?:['’][A-Za-z]+)?/g)].map((m) => ({ key: m[0].toLowerCase(), start: m.index ?? 0, end: (m.index ?? 0) + m[0].length }));

/** Where `anchor` (consecutive words) occurs in `ws`, at or after `from`. */
function occurrences(ws: Word[], anchor: string[], from = 0): number[] {
  const out: number[] = [];
  for (let i = from; i + anchor.length <= ws.length; i++) if (anchor.every((k, j) => ws[i + j].key === k)) out.push(i);
  return out;
}

/** How many words of a generalization a splice may replace ("one of the listed part numbers"). */
const MAX_REPLACED_WORDS = 12;
/** How far from the dropped tokens, in words, an anchor may be. */
const MAX_ANCHOR_DISTANCE = 8;
/** Where one clause ends and another begins (as splitCompound reads it). */
const CLAUSE_BREAK = /;|,\s+(?:and|but|while|whereas)\s+|\s+(?:and also|as well as that)\s+/i;

/**
 * Put a stretch of the answer back into the claim that generalized it. `from`..`to` are offsets in
 * `sentence` that span the dropped tokens.
 *
 * It looks outward from that stretch, on each side, for the nearest words the answer and the claim
 * share (three words together, then two, then one long word), up to eight words away. Those are the
 * anchors: they must occur in the claim in order, the left one exactly once. What the claim has between
 * them is replaced by what the answer has between them, word for word. Null when the claim doesn't
 * line up that way, or when it would lose more than a short phrase.
 *
 *   answer  "... (LPC) blade having part number (P/N) FK23411, FW15393, or LV11570, installed."
 *   claim   "... (LPC) blade having one of the listed part numbers installed."
 *   result  "... (LPC) blade having part number (P/N) FK23411, FW15393, or LV11570, installed."
 */
export function spliceIntoClaim(sentence: string, from: number, to: number, claim: string): string | null {
  const sw = wordsAt(sentence);
  const cw = wordsAt(claim);
  const i0 = sw.findIndex((w) => w.end > from);
  let i1 = -1;
  for (let i = sw.length - 1; i >= 0; i--) {
    if (sw[i].start < to) {
      i1 = i;
      break;
    }
  }
  if (i0 < 0 || i1 < i0) return null;
  /** The answer words just outside the stretch, `away` words further out, `len` of them. */
  const anchorAt = (side: 'left' | 'right', away: number, len: number): Word[] | null => {
    const a = side === 'left' ? sw.slice(i0 - away - len, i0 - away) : sw.slice(i1 + 1 + away, i1 + 1 + away + len);
    return (side === 'left' ? i0 - away - len >= 0 : true) && a.length === len ? a : null;
  };
  /** The nearest anchor on one side: { where it is in the claim, where it ends or starts in the answer }. */
  const find = (side: 'left' | 'right', after = 0): { at: number; len: number; edge: number } | null => {
    for (const lens of [[3, 2], [1]]) {
      for (let away = 0; away <= MAX_ANCHOR_DISTANCE; away++) {
        for (const len of lens) {
          const a = anchorAt(side, away, len);
          if (!a || (len === 1 && a[0].key.length < 5)) continue;
          const hits = occurrences(cw, a.map((w) => w.key), after);
          if (side === 'left' ? hits.length === 1 : hits.length >= 1) return { at: hits[0], len, edge: side === 'left' ? a[len - 1].end : a[0].start };
        }
      }
    }
    return null;
  };
  // With nothing before the stretch in the answer, the claim's own opening stands; likewise its ending.
  const left = i0 === 0 ? null : find('left');
  if (i0 !== 0 && !left) return null;
  const afterLeft = left ? left.at + left.len : 0;
  const right = i1 === sw.length - 1 ? null : find('right', afterLeft);
  if (i1 !== sw.length - 1 && !right) return null;
  // Enough shared words to be sure of the place: three between the two sides. One long word alone is not.
  if ((left?.len ?? 0) + (right?.len ?? 0) < 3) return null;
  const replaced = (right ? right.at : cw.length) - afterLeft;
  if (replaced < 0 || replaced > MAX_REPLACED_WORDS) return null;
  const leftEdge = left ? left.edge : 0;
  const rightEdge = right ? right.edge : sentence.length;
  // The answer's words between an anchor and the tokens must be the same clause: joining another
  // clause onto the claim would turn one fact into two.
  if (CLAUSE_BREAK.test(sentence.slice(leftEdge, from)) || CLAUSE_BREAK.test(sentence.slice(to, rightEdge))) return null;
  const head = left ? claim.slice(0, cw[afterLeft - 1].end) : '';
  const tail = right ? claim.slice(cw[right.at].start) : '';
  const middle = sentence.slice(leftEdge, rightEdge);
  const out = `${head}${middle}${tail}`.replace(/\s+/g, ' ').trim();
  return finishSentence(right ? out : out.replace(/[.!]+$/, ''));
}

/** Dropped tokens that sit together: a list, a range, a number with its neighbors. */
function groupsOfTokens(tokens: ExactToken[], sentence: TextRange): ExactToken[][] {
  const out: ExactToken[][] = [];
  for (const t of tokens) {
    const last = out[out.length - 1];
    const prev = last?.[last.length - 1];
    // Together when at most three words separate them ("FK23411, FK25441, or LV11570"; "2001 through 2999").
    if (prev && wordsAt(sentence.text.slice(prev.end - sentence.start, t.start - sentence.start)).length <= 3) last.push(t);
    else out.push([t]);
  }
  return out;
}

/**
 * Put back every exact token the claims left out. First choice: into the claim that generalized it
 * (spliceIntoClaim), so the claim stays one fact. Otherwise the clause of the answer that holds the
 * token becomes a claim of its own, in the answer's words.
 */
export function tokenNet(answer: string, accepted: AcceptedClaim[], sourceLabels?: SourceLabels): TokenNetResult {
  const dropped = uncoveredTokens(answer, accepted, sourceLabels);
  if (!dropped.length) return { claims: accepted, dropped, spliced: 0, added: 0 };
  const claims = accepted.map((c) => ({ ...c }));
  let spliced = 0;
  let added = 0;
  const states = (text: string, t: ExactToken) => {
    const c = claimTokens(text);
    return tokensOf(answer.slice(t.start, t.end)).some((x) => stated(x, c));
  };
  for (const s of splitSentences(answer)) {
    const here = dropped.filter((t) => t.start >= s.start && t.end <= s.end);
    if (!here.length) continue;
    for (const group of groupsOfTokens(here, s)) {
      // A splice earlier in this sentence may already have put these back.
      const open = group.filter((t) => !claims.some((c) => states(c.text, t)));
      if (!open.length) continue;
      const from = open[0].start - s.start;
      const to = open[open.length - 1].end - s.start;
      // Claims taken from this sentence first, most alike first.
      const sStems = new Set(contentStems(s.text));
      const order = claims
        .map((c, i) => ({ i, here: c.answer_start !== null && c.answer_end !== null && c.answer_start < s.end && c.answer_end > s.start, alike: contentStems(c.text).filter((w) => sStems.has(w)).length }))
        .filter((x) => x.alike > 0)
        .sort((a, b) => Number(b.here) - Number(a.here) || b.alike - a.alike);
      for (const { i } of order) {
        const text = spliceIntoClaim(s.text, from, to, claims[i].text);
        if (!text || !open.every((t) => states(text, t)) || claims.some((c, j) => j !== i && c.text.trim() === text)) continue;
        claims[i] = { ...claims[i], text, claim_type: classifyClaim(text), material: true, origin: 'coverage' };
        spliced++;
        break;
      }
    }
    // Whatever no claim could take: the clause that holds it, or the whole sentence.
    const left = here.filter((t) => !claims.some((c) => states(c.text, t)));
    if (!left.length) continue;
    const parts = splitCompound(s.text);
    let chosen = parts.filter((p) => left.some((t) => states(p, t)));
    if (!left.every((t) => chosen.some((p) => states(p, t)))) chosen = [s.text];
    for (const part of chosen) {
      if (claims.some((c) => c.text.trim() === part.trim())) continue;
      const loc = locateQuote(answer, part.replace(/\.$/, ''));
      claims.push({ text: part, claim_type: classifyClaim(part), material: true, answer_start: loc.ok ? loc.span.start : s.start, answer_end: loc.ok ? loc.span.end : s.end, origin: 'coverage' });
      added++;
    }
  }
  return { claims, dropped, spliced, added };
}

export { EXTERNAL_COMPARATIVE, OUT_OF_SCOPE };

/**
 * 13.0.0: the answer's own words for two kinds of sentence, whatever claims the extractor made of them, so the same
 * sentence is the same claim in every answer, and a model's rewording cannot change its verdict.
 *   - A list of instructions ("To qualify, return …, keep …, and include …") is claimed item by item: the lead-in and
 *     one item each.
 *   - A sentence the answer labels as advice or a disclaimer is claimed as written, label included, and is not
 *     material (so code marks it out of scope).
 * An extracted claim is replaced only when it lies in such a sentence: most of its located range inside it, and most of
 * its content words from it. Every other claim is kept as it was.
 */
export function answerUnits(answer: string, accepted: AcceptedClaim[]): AcceptedClaim[] {
  const units: { range: TextRange; claims: AcceptedClaim[] }[] = [];
  for (const s of splitSentences(answer)) {
    if (isAdvisory(s.text)) {
      units.push({ range: s, claims: [{ text: finishSentence(s.text), claim_type: 'opinion', material: false, answer_start: s.start, answer_end: s.end, origin: 'model_split' }] });
      continue;
    }
    for (const g of semicolonSegments(s)) {
      const list = instructionList(g);
      if (!list || list.items.length < 2 || !list.items.every((it) => words(it.text).length >= 2)) continue;
      units.push({
        range: g,
        claims: list.items.map((it) => {
          const text = finishSentence(capitalize(withLead(list, it)));
          return { text, claim_type: classifyClaim(text), material: true, answer_start: it.start, answer_end: it.end, origin: 'model_split' as const };
        }),
      });
    }
  }
  if (!units.length) return accepted;
  const within = (c: AcceptedClaim, r: TextRange) => {
    if (c.answer_start === null || c.answer_end === null) return false;
    const span = Math.max(1, c.answer_end - c.answer_start);
    return Math.min(c.answer_end, r.end) - Math.max(c.answer_start, r.start) >= 0.5 * span && coverage(contentStems(c.text), r.text) >= 0.6;
  };
  const kept = accepted.filter((c) => !units.some((u) => within(c, u.range)));
  const seen = new Set(kept.map((c) => normalize(c.text).toLowerCase()));
  const added = units.flatMap((u) => u.claims).filter((c) => !seen.has(normalize(c.text).toLowerCase()));
  return [...kept, ...added].sort((a, b) => (a.answer_start ?? Number.MAX_SAFE_INTEGER) - (b.answer_start ?? Number.MAX_SAFE_INTEGER));
}
