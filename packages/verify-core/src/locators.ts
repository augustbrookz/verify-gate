/**
 * Locators: the requirement IDs and section numbers a text names. A specification labels its
 * requirements (FR-012, ENG-010, NFR-3, DP-07, REQ-FUN-043); an answer about it names them
 * ("per FR-082", "section 3.2.4"). Retrieval prefers the passage a claim names (rules-next),
 * long documents are split into one source per requirement, and a citation names both the
 * section and the requirement a quote sits in.
 *
 * A requirement's LABEL is its ID where a requirement starts: at the start of a line (after a
 * bullet, a list number, a table pipe or bold markers), or at the start of a sentence when a
 * requirement statement follows ("FR-082: …", "FR-082 (Essential) …", "FR-082 The editor shall
 * …"). An ID inside a sentence ("never exceed the daily cap (REQ-FUN-043)") is a reference, not
 * a label: a quote after it still belongs to the requirement whose label precedes it.
 */

/** Requirement IDs: the prefixed families (FR-, NFR-, ENG-, DP-, …) and REQ-<family>-<n>. */
export const REQUIREMENT_ID_SOURCE = String.raw`\b(?:REQ-[A-Z]{2,6}-\d{1,4}|(?:FR|NFR|ENG|DP|SR|UR|SYS|BR|TR|IR|DR|QR|PR|SEC|PERF|UC|AC|CR|OR|REQ)-\d{1,4}(?:\.\d{1,3})?)\b`;

export function requirementIds(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(new RegExp(REQUIREMENT_ID_SOURCE, 'g'))) if (!out.includes(m[0])) out.push(m[0]);
  return out;
}

/** Section numbers, appendix letters and requirement IDs a sentence names. */
export function citedLocators(sentence: string): { sections: string[]; reqs: string[] } {
  const sections = new Set<string>();
  for (const m of sentence.matchAll(/\b(?:section|sec\.|§|clause|paragraph)\s*(\d+(?:\.\d+)*)/gi)) sections.add(m[1]);
  for (const m of sentence.matchAll(/\bappendix\s+([A-Z])\b/gi)) sections.add(m[1].toUpperCase());
  return { sections: [...sections], reqs: requirementIds(sentence) };
}

const LINE_LEAD = /^[ \t]*(?:[-*•+][ \t]+|\d{1,3}[.)][ \t]+|[a-z][.)][ \t]+|\|[ \t]*|#{1,6}[ \t]+)?(?:\*\*|__|\[)?[ \t]*$/;
const SENTENCE_END_BEFORE = /[.!?;]["'”’)\]]?[ \t]+$/;
const STATEMENT_AFTER = /^(?:\*\*|__|\])?[ \t]*(?:[:.–—-]|\([^)\n]{0,60}\)|[ \t]+(?:The|A|An|Each|Every|All|When|If|On|After|Before|No|Only|Users?|System)\b[^\n]{0,240}?\b(?:shall|must|should|will|may)\b)/;

export interface RequirementLabel {
  id: string;
  /** Offset of the ID. */
  index: number;
  /** Where the requirement's text starts: its line, or its sentence. */
  unitStart: number;
}

/** Every requirement label in a text, in order. */
export function requirementLabels(text: string): RequirementLabel[] {
  const out: RequirementLabel[] = [];
  for (const m of text.matchAll(new RegExp(REQUIREMENT_ID_SOURCE, 'g'))) {
    const index = m.index ?? 0;
    const lineStart = text.lastIndexOf('\n', index - 1) + 1;
    const lead = text.slice(lineStart, index);
    const after = text.slice(index + m[0].length, index + m[0].length + 300);
    if (LINE_LEAD.test(lead)) out.push({ id: m[0], index, unitStart: lineStart });
    else if (SENTENCE_END_BEFORE.test(lead) && STATEMENT_AFTER.test(after)) out.push({ id: m[0], index, unitStart: index });
  }
  return out;
}

/** A paragraph that continues the requirement above it (its rationale, a note, a sub-list). */
const CONTINUATION = /^(?:[ \t]+\S|[a-z]|[-*•+][ \t]|\d{1,3}[.)][ \t]|(?:Rationale|Notes?|Acceptance|Fit criteri|Priority|Source|Verification|Verify|Test|Examples?|Exceptions?|Dependenc|Constraints?|Inputs?|Outputs?|Pre-?conditions?|Post-?conditions?|Comments?|Error)\b)/;

export interface RequirementUnit {
  /** The requirement's ID; null for text outside any requirement (a section's introduction). */
  req: string | null;
  start: number;
  end: number;
}

/**
 * A text cut into requirements: each label starts a unit that runs to the next label. Text
 * before the first label, and paragraphs after a requirement that do not continue it, are
 * units of their own with no requirement. Units cover the text without gaps.
 */
export function requirementUnits(text: string): RequirementUnit[] {
  const labels = requirementLabels(text);
  if (!labels.length) return [{ req: null, start: 0, end: text.length }];
  const units: RequirementUnit[] = [];
  if (labels[0].unitStart > 0) units.push({ req: null, start: 0, end: labels[0].unitStart });
  for (let i = 0; i < labels.length; i++) {
    const start = labels[i].unitStart;
    const end = i + 1 < labels.length ? labels[i + 1].unitStart : text.length;
    if (end <= start) continue;
    let cut = end;
    const body = text.slice(start, end);
    for (const br of body.matchAll(/\n[ \t]*\n+/g)) {
      const pStart = (br.index ?? 0) + br[0].length;
      if (pStart >= body.length) break;
      if (!CONTINUATION.test(body.slice(pStart))) {
        cut = start + pStart;
        break;
      }
    }
    units.push({ req: labels[i].id, start, end: cut });
    if (cut < end) units.push({ req: null, start: cut, end });
  }
  return units.filter((u) => text.slice(u.start, u.end).trim());
}

/**
 * The requirement a position in a text belongs to: the unit (requirementUnits) holding it. When
 * the text carries no label at all, the last ID named before the position in its paragraph
 * (the 1.x behavior, for a requirement whose label was lost in extraction), else null.
 */
export function requirementAt(text: string, offset: number): string | null {
  const units = requirementUnits(text);
  if (units.some((u) => u.req)) {
    const u = units.find((x) => offset >= x.start && offset < x.end) ?? (offset >= text.length ? units[units.length - 1] : null);
    return u?.req ?? null;
  }
  const paraStart = Math.max(0, text.lastIndexOf('\n\n', Math.max(0, offset - 1)));
  const lineEnd = (() => {
    const i = text.indexOf('\n', offset);
    return i < 0 ? text.length : i;
  })();
  const window = text.slice(paraStart, lineEnd);
  let best: string | null = null;
  let first: string | null = null;
  for (const m of window.matchAll(new RegExp(REQUIREMENT_ID_SOURCE, 'g'))) {
    first ??= m[0];
    if (paraStart + (m.index ?? 0) <= offset) best = m[0];
  }
  return best ?? first;
}

/** Where a source sits: its section number and requirement, read from its id ("9.10:FR-082", "3.2.4 (part 2)") and title. */
export function sourceLocator(source: { id: string; title?: string | null }): { section: string | null; req: string | null } {
  const sec = /^(\d+(?:\.\d+)*|[A-Z])(?=$|[:\s(])/.exec(source.id)?.[1] ?? null;
  const fromId = /:(.+)$/.exec(source.id)?.[1] ?? null;
  const req = (fromId && requirementIds(fromId)[0]) ?? null;
  return { section: sec, req };
}
