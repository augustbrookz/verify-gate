/**
 * How a claim's evidence is said, on every surface (13.0.0, after a partner's evaluation of fast mode):
 *   - every passage is named by its source: the source's title, else its id;
 *   - sources that disagree are reported as "conflicting sources", quoting both passages with their source names;
 *   - a claim is never called absent from the sources while a passage is shown beside it: the passage is the closest
 *     one, and the words say so.
 * Wording only: no verdict depends on anything here.
 */
import type { ClaimResult, SourceInput, Span } from './contract';

export const sourceName = (sources: Pick<SourceInput, 'id' | 'title'>[], id: string): string => sources.find((s) => s.id === id)?.title?.trim() || id;

const clip = (q: string, n = 160): string => {
  const t = q.replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t;
};

/** "conflicting sources: “…” (Policy 2024) and “…” (Policy 2025)". */
export function conflictingSourcesLine(c: Pick<ClaimResult, 'provenance'>, sources: Pick<SourceInput, 'id' | 'title'>[]): string {
  const picks: Span[] = [];
  const seen = new Set<string>();
  for (const sp of c.provenance.spans) {
    const k = `${sp.source_id}\u0000${sp.quote}`;
    if (seen.has(k) || !sp.quote.trim()) continue;
    seen.add(k);
    picks.push(sp);
  }
  const a = picks[0];
  if (!a) return 'conflicting sources: the passages could not be located';
  const b = picks.find((p) => p.source_id !== a.source_id) ?? picks[1];
  const one = (sp: Span) => `“${clip(sp.quote)}” (${sourceName(sources, sp.source_id)})`;
  return b ? `conflicting sources: ${one(a)} and ${one(b)}` : `conflicting sources: ${one(a)}; the other passage could not be located`;
}

/** What to say of a claim no passage supports, when a passage is shown with it. */
export const NO_SUPPORT_WITH_PASSAGE = 'the closest passage, shown, does not state this';
