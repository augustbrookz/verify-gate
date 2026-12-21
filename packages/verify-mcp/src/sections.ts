/**
 * Section-aware splitting of a long document (a requirements specification, a policy
 * manual, a contract) into Verify sources, one per numbered section, so that every
 * citation names the section ("3.2.4 Transfers and fare capping") and, where the quoted
 * passage sits in a numbered requirement, the requirement ID ("REQ-FUN-043").
 *
 * Works on plain text as extracted from PDF, DOCX, Markdown or a paste: a heading is a line
 * that starts with a dotted number ("3.2.4 Transfers …"), an appendix label ("Appendix B.
 * Fare policy tables") or a Markdown heading. Text before the first heading becomes the
 * "front" source. A section longer than `maxSourceChars` is split at paragraph breaks into
 * numbered parts, so nothing is ever dropped silently; the caller decides what to do when
 * the whole document exceeds its limit.
 */
import { citedLocators, requirementAt, requirementUnits, sourceLocator } from '../../verify-core/src/locators';

export { citedLocators };

/** The shape of a Verify source (kept local so this file has no dependencies). */
export interface SectionSource {
  id: string;
  title?: string;
  text: string;
}

export interface DocumentSection {
  /** "3.2.4", "B", "front", "3.2.4 (part 2)", or with requirement units "3.2.4:REQ-FUN-043". */
  id: string;
  /** "Section 3.2.4 — Transfers and fare capping". */
  title: string;
  text: string;
  /** Character offset of `text` in the original document. */
  start: number;
  end: number;
}

const HEADING = /^(?:#{1,6}\s+)?(?:(\d+(?:\.\d+)*)\.?|(Appendix\s+[A-Z])\.?)\s+([A-Z][^\n]{1,110}?)\s*$/;
// Running headers and footers that PDF extraction repeats on every page.
const PAGE_LINE = /^(?:.{0,60}\bPage\s+\d+\s+(?:of|\/)\s+\d+.{0,20}|\s*\d{1,3}\s*)$/;
// Table-of-contents lines ("   3.2 Functional requirements") sit in a block of such lines and
// carry no body text; a heading that is immediately followed by another heading at a deeper
// or equal level with nothing between is treated as a contents line, not a section.

function headingOf(line: string): { id: string; title: string } | null {
  const m = HEADING.exec(line.trim());
  if (!m) return null;
  const title = m[3].trim();
  if (/^(?:Table|Figure|Note|Step)\b/i.test(title)) return null;
  // A numbered list item is a sentence: it ends in punctuation or runs past a heading's
  // length ("1. Accept or refuse a tap at a validator within the time in …" is not "1 Introduction").
  if (/[.!?;:,]$/.test(title) || title.split(/\s+/).length > 12) return null;
  // A wrapped table-of-contents line ("References 1.6 Document conventions") is not a heading.
  if (/\s\d+(?:\.\d+)*\.?\s+[A-Z]/.test(title)) return null;
  const id = m[1] ?? m[2]!.replace(/^Appendix\s+/i, '');
  return { id, title };
}

/** Markdown-only noise that would otherwise sit inside a section's text. */
function stripMarkdown(text: string): string {
  return text
    .replace(/^\s*---+\s*$/gm, '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1$2')
    .replace(/^\s*\|?\s*-{3,}\s*(\|\s*-{3,}\s*)*\|?\s*$/gm, '');
}

/**
 * `requirementUnits`: a section whose requirements carry labels (FR-012, ENG-010, NFR-3, DP-07,
 * REQ-FUN-043) becomes one source per requirement ("3.2.4:REQ-FUN-043", titled "Section 3.2.4,
 * REQ-FUN-043"), plus a source for the section's text outside any requirement. A passage then
 * never runs from one requirement into the next, and every citation names both.
 */
export function splitIntoSections(document: string, opts: { maxSourceChars?: number; requirementUnits?: boolean } = {}): DocumentSection[] {
  const maxChars = opts.maxSourceChars ?? 100_000;
  // Drop page footers/headers in place (the line stays, blank, so offsets still map).
  const text = document.replace(/\r\n?/g, '\n').split('\n').map((l) => (PAGE_LINE.test(l) ? '' : l)).join('\n');
  const lines = text.split('\n');
  const offsets: number[] = [];
  let pos = 0;
  for (const l of lines) {
    offsets.push(pos);
    pos += l.length + 1;
  }

  // Pass 1: candidate headings by line.
  const heads = lines.map((l) => headingOf(l));
  // Pass 2: a run of heading lines with nothing between them is a table of contents.
  const isToc = new Array<boolean>(lines.length).fill(false);
  for (let i = 0; i < lines.length; i++) {
    if (!heads[i]) continue;
    let j = i + 1;
    while (j < lines.length && lines[j].trim() === '') j++;
    if (j < lines.length && heads[j]) {
      // Two headings with nothing between: the first has no body. Keep it only when it is a
      // parent of the next (e.g. "3. Specific requirements" before "3.1 …").
      const a = heads[i]!.id;
      const b = heads[j]!.id;
      if (!(b.startsWith(a + '.') || /^[A-Z]$/.test(a))) isToc[i] = true;
    }
  }
  // A table of contents repeats the real headings: when the same number and title occur more
  // than once, every occurrence but the last is a contents line.
  const seen = new Map<string, number[]>();
  heads.forEach((h, i) => {
    if (!h) return;
    const k = `${h.id} ${h.title.toLowerCase()}`;
    seen.set(k, [...(seen.get(k) ?? []), i]);
  });
  for (const idxs of seen.values()) if (idxs.length > 1) for (const i of idxs.slice(0, -1)) isToc[i] = true;
  // Four or more heading lines in a row with no blank line between them is a contents block.
  for (let i = 0; i < lines.length; i++) {
    if (!heads[i]) continue;
    let k = i;
    while (k < lines.length && heads[k]) k++;
    if (k - i >= 4) for (let m = i; m < k; m++) isToc[m] = true;
    i = k;
  }

  const raw: DocumentSection[] = [];
  let cur: { id: string; title: string; start: number; lineStart: number } = { id: 'front', title: 'Front matter', start: 0, lineStart: 0 };
  const close = (endLine: number) => {
    const start = offsets[cur.lineStart] ?? 0;
    const end = endLine < lines.length ? offsets[endLine] : text.length;
    const body = stripMarkdown(text.slice(start, end)).trim();
    if (body) raw.push({ id: cur.id, title: cur.id === 'front' ? cur.title : `Section ${cur.id} — ${cur.title}`, text: body, start, end });
  };
  for (let i = 0; i < lines.length; i++) {
    const h = heads[i];
    if (!h || isToc[i]) continue;
    close(i);
    cur = { id: h.id, title: h.title, start: offsets[i], lineStart: i };
  }
  close(lines.length);

  // Pass 2b (optional): one source per requirement.
  const units: DocumentSection[] = [];
  for (const s of raw) {
    const us = opts.requirementUnits ? requirementUnits(s.text) : [];
    if (!us.some((u) => u.req)) {
      units.push(s);
      continue;
    }
    const used = new Map<string, number>();
    let rest = 0;
    for (const u of us) {
      const body = s.text.slice(u.start, u.end).trim();
      if (!body) continue;
      let id: string;
      let title: string;
      if (u.req) {
        const n = (used.get(u.req) ?? 0) + 1;
        used.set(u.req, n);
        id = `${s.id}:${u.req}${n > 1 ? ` (${n})` : ''}`;
        title = `${s.id === 'front' ? 'Front matter' : /^[A-Z]$/.test(s.id) ? `Appendix ${s.id}` : `Section ${s.id}`}, ${u.req}`;
      } else {
        rest++;
        id = rest === 1 ? s.id : `${s.id} (part ${rest})`;
        title = rest === 1 ? s.title : `${s.title} (part ${rest})`;
      }
      units.push({ id, title, text: body, start: s.start, end: s.end });
    }
  }

  // Pass 3: split oversized sections at paragraph breaks into numbered parts.
  const out: DocumentSection[] = [];
  for (const s of units) {
    if (s.text.length <= maxChars) {
      out.push(s);
      continue;
    }
    const paras = s.text.split(/\n{2,}/);
    let part = 1;
    let buf = '';
    let bufStart = s.start;
    let cursor = s.start;
    const flush = () => {
      if (!buf.trim()) return;
      out.push({ id: `${s.id} (part ${part})`, title: `${s.title} (part ${part})`, text: buf.trim(), start: bufStart, end: cursor });
      part++;
      buf = '';
      bufStart = cursor;
    };
    for (const p of paras) {
      if (buf.length + p.length + 2 > maxChars) flush();
      buf += (buf ? '\n\n' : '') + p;
      cursor += p.length + 2;
    }
    flush();
  }
  return out;
}

/** Sources for the engine: one per section, ids and titles that read as citations. */
export function sectionsToSources(sections: DocumentSection[]): SectionSource[] {
  return sections.map((s) => ({ id: s.id, title: s.title, text: s.text }));
}

/**
 * The requirement ID a quoted passage belongs to: the requirement whose label precedes it (an ID
 * at the start of a line or of a requirement statement), not an ID the requirement merely refers
 * to. Null when the passage is not inside a labeled requirement.
 */
export function requirementIdAt(sourceText: string, offset: number): string | null {
  return requirementAt(sourceText, offset);
}

/** "Section 3.2.4, REQ-FUN-043" / "Section 3.2.4" / "Appendix B" for a citation line. */
export function citationLabel(source: { id: string; title?: string | null } | null | undefined, reqId: string | null): string | null {
  if (!source) return null;
  // A requirement unit ("3.2.4:REQ-FUN-043") names its own requirement.
  const unit = sourceLocator(source);
  const base = source.id.replace(/:.+$/, '');
  const sec = /^[A-Z]$/.test(base) ? `Appendix ${base}` : base === 'front' ? 'Front matter' : /^\d/.test(base) ? `Section ${base}` : source.title ?? source.id;
  const req = unit.req ?? reqId;
  return req ? `${sec}, ${req}` : sec;
}

export interface CitationMismatch {
  claim_index: number;
  /** What the answer named. */
  cited: string;
  /** Where the evidence sits. */
  evidence: string;
}

/**
 * Where an answer names a section or requirement that is in the document but is not where
 * the claim's supporting evidence sits. Only locators that exist in the document count, so a
 * made-up "REQ-X-999" is left to the span check. A parent section counts as a match for its
 * subsections ("section 3.2" for evidence in 3.2.4).
 */
export function findCitationMismatches(
  claims: { index: number; sentence: string; evidence: { source_id: string; start: number }[] }[],
  sources: SectionSource[],
): CitationMismatch[] {
  const sectionOf = (id: string) => id.replace(/ \(part \d+\)$/, '').replace(/:.+$/, '');
  const ids = new Set(sources.map((s) => sectionOf(s.id)));
  const allText = sources.map((s) => s.text).join('\n');
  const reqExists = (r: string) => new RegExp(`\\b${r}\\b`).test(allText);
  const out: CitationMismatch[] = [];
  for (const c of claims) {
    if (!c.evidence.length) continue;
    const { sections, reqs } = citedLocators(c.sentence);
    const evSections = c.evidence.map((e) => sectionOf(e.source_id));
    const evReqs = c.evidence.map((e) => {
      const src = sources.find((s) => s.id === e.source_id);
      return src ? (sourceLocator(src).req ?? requirementIdAt(src.text, e.start)) : null;
    });
    // The evidence's own sentence naming the cited requirement also agrees with the citation.
    const evText = c.evidence.map((e) => {
      const src = sources.find((s) => s.id === e.source_id);
      if (!src) return '';
      const a = Math.max(0, src.text.lastIndexOf('\n', e.start) + 1);
      const b = src.text.indexOf('\n', e.start);
      return src.text.slice(a, b < 0 ? src.text.length : b);
    });
    for (const sec of sections) {
      if (!ids.has(sec)) continue;
      const ok = evSections.some((ev) => ev === sec || ev.startsWith(`${sec}.`));
      if (!ok) out.push({ claim_index: c.index, cited: /^[A-Z]$/.test(sec) ? `Appendix ${sec}` : `Section ${sec}`, evidence: citationLabel({ id: c.evidence[0].source_id }, evReqs[0] ?? null) ?? evSections[0] });
    }
    for (const r of reqs) {
      if (!reqExists(r)) continue;
      if (!evReqs.includes(r) && !evText.some((t) => new RegExp(`\\b${r.replace(/\./g, '\\.')}\\b`).test(t))) out.push({ claim_index: c.index, cited: r, evidence: citationLabel({ id: c.evidence[0].source_id }, evReqs[0] ?? null) ?? evSections[0] });
    }
  }
  return out;
}
