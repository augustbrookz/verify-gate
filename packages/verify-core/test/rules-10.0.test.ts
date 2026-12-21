/**
 * Rules 10.0.0 / 10.1.0 (the owner's long-source brief of 2026-12-02): long sources.
 *
 *   V05  a statement word for word in a source is linked to its passage: after a lead-in that holds
 *        ("According to LR-0350, …"), past near twins elsewhere in the same document, and on word
 *        boundaries; and such a claim is never contradicted or unsupported without a quoted passage
 *        that conflicts with it or qualifies it.
 *   V07  an answer that restates a requirement without its exception or condition is a dropped
 *        condition naming the clause, whatever the model made of it.
 *
 * The development cases are bench/verify-answer/long-source/ (synthetic, over 100,000 characters
 * each); these are the general rules, on small sources.
 */
import { describe, expect, it } from 'vitest';
import { runEngine, type Adjudicator, type Extractor } from '../src/engine';
import { codeFacts, droppedConditionIn, hashSources, leadInMatch, locateWhole, nearTwins } from '../src/rules';

const cost = { provider: 'fake', model: 'fake', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 };
const judge = (verdict: string, evidence: { source_id: string; quote: string; role: string }[] = []): Adjudicator => async () =>
  ({ ok: true, model: 'fake', prompt_version: 'test', cost, adjudication: { verdict, reason: 'fake', evidence, source_qualifiers: [], conflict_type: verdict === 'contradicted' ? 'number' : 'none', unverifiable_reason: 'none', arithmetic: null } }) as never;
/** One claim per answer, the answer itself (as an extractor that copies the sentence would). */
const whole: Extractor = async ({ answer }) => ({ ok: true, candidates: [{ text: answer, answer_quote: answer, claim_type: 'factual', material: true }] as never, cost: [], model: 'x', prompt_version: 'x' });
const run = (answer: string, text: string, adjudicate: Adjudicator, title = 'Specification') =>
  runEngine({ question: 'What does the specification require?', answer, sources: [{ id: 'spec', title, text }] }, { extract: whole, adjudicate, allowStrong: false, deliberation: 'off' });

/** A specification with many requirements built on the same few sentence patterns. */
function spec(): string {
  const lines = ['# Example requirements', ''];
  const parts = ['timeline editor', 'export queue', 'audio mixer', 'caption studio', 'asset library', 'review portal'];
  for (let i = 1; i <= 60; i++) {
    lines.push(`EX-${String(i).padStart(4, '0')}: The ${parts[i % parts.length]} shall keep each draft ${i % 2 ? 'version' : 'snapshot'} for ${i + 10} days.`);
    lines.push(`Rationale: required by the data protection review of revision ${i}.`);
    lines.push('');
  }
  lines.push('EX-0100: The export queue shall notify the project owner within 15 minutes when a render fails, unless the workspace is offline.', '');
  lines.push('EX-0101: Except for plugins, the asset library shall keep each upload for 45 days.', '');
  lines.push('EX-0102: The review portal shall lock a comment after 5 failed attempts, except as provided in EX-0007.', '');
  return lines.join('\n');
}
const SPEC = spec();
const SRC = hashSources([{ id: 'spec', title: 'Specification', text: SPEC }]);

describe('V05: a statement word for word in a long source', () => {
  it('is found on word boundaries: "revision 1" is not inside "revision 17"', () => {
    const r = locateWhole(SPEC, 'Rationale: required by the data protection review of revision 1');
    expect(r.ok).toBe(true);
    if (r.ok) expect(SPEC.slice(r.span.end, r.span.end + 1)).toBe('.');
    expect(locateWhole('The limit is 50 items.', 'The limit is 5').ok).toBe(false);
  });

  it('a near twin elsewhere in the same document is not a conflicting source', async () => {
    const facts = codeFacts('Rationale: required by the data protection review of revision 18.', SRC);
    expect(facts.whole).not.toBeNull();
    expect(facts.templateConflicts.length).toBeGreaterThan(10);
    expect(nearTwins(facts).length).toBe(facts.templateConflicts.filter((c) => c.kind !== 'modality').length);
    const c = (await run('Rationale: required by the data protection review of revision 18.', SPEC, judge('contradicted', [{ source_id: 'spec', quote: 'not a sentence of the source', role: 'conflicts' }]))).claims[0];
    expect(c.verdict).toBe('supported');
    expect(c.provenance.rule_id).toBe('R-VERBATIM-SUPPORTED');
  });

  it('but one that reads as a change still decides as before', () => {
    const text = 'Retention\n\nDrafts are kept for 30 days.\n\nUpdate\n\nAs of revision 4, drafts are kept for 60 days.';
    const facts = codeFacts('Drafts are kept for 30 days.', hashSources([{ id: 's', title: 't', text }]));
    expect(facts.whole).not.toBeNull();
    expect(nearTwins(facts)).toEqual([]);
  });

  it('after a lead-in naming the requirement it is, the statement is supported in code', async () => {
    const answer = 'According to EX-0012, the timeline editor shall keep each draft snapshot for 22 days.';
    expect(leadInMatch(answer, SRC)?.leadIn).toBe('According to EX-0012,');
    const c = (await run(answer, SPEC, judge('contradicted', [{ source_id: 'spec', quote: 'The export queue never keeps drafts.', role: 'conflicts' }]))).claims[0];
    expect(c.verdict).toBe('supported');
    expect(c.provenance.checks.some((k) => /after the lead-in "According to EX-0012,"/.test(k.detail))).toBe(true);
  });

  it('a lead-in naming another requirement, or someone else, does not hold', () => {
    expect(leadInMatch('According to EX-0013, the timeline editor shall keep each draft snapshot for 22 days.', SRC)).toBeNull();
    expect(leadInMatch('According to the CEO, the timeline editor shall keep each draft snapshot for 22 days.', SRC)).toBeNull();
    expect(leadInMatch('Per the specification, the timeline editor shall keep each draft snapshot for 22 days.', SRC)).not.toBeNull();
    expect(leadInMatch('EX-0012: The timeline editor shall keep each draft snapshot for 22 days.', SRC)).not.toBeNull();
  });

  it('a verbatim claim whose code support is held back is never "unverified contradiction": it is left for review', async () => {
    // A newer document on the same topic holds back code's verbatim support (possible supersession);
    // the model then says contradicted, quoting nothing in the sources.
    const sources = [
      { id: 'old', title: 'Policy, January 5, 2025', text: 'Policy dated January 5, 2025.\n\nThe export queue shall keep each draft for 30 days.' },
      { id: 'new', title: 'Policy, March 1, 2026', text: 'Policy dated March 1, 2026.\n\nDraft retention in the export queue is described in the admin guide.' },
    ];
    const r = await runEngine({ question: 'q', answer: 'The export queue shall keep each draft for 30 days.', sources }, { extract: whole, adjudicate: judge('contradicted', [{ source_id: 'new', quote: 'The export queue keeps drafts for 90 days.', role: 'conflicts' }]), allowStrong: false, deliberation: 'off' });
    const c = r.claims[0];
    expect(c.verdict).not.toBe('unsupported');
    expect(c.verdict).not.toBe('contradicted');
    if (c.verdict === 'unverifiable') {
      expect(c.failure_reason).toBe('needs_review');
      expect(c.provenance.rule_id).toMatch(/^R-VERBATIM-NO-NAMED-CONFLICT:/);
    }
  });

  it('a contradiction that quotes a real passage still stands', async () => {
    const text = 'Plan A\n\nThe export queue shall keep each draft for 30 days.\n\nPlan B\n\nThe export queue shall keep each draft for 45 days.';
    const r = await runEngine({ question: 'q', answer: 'The export queue shall keep each draft for 45 days under Plan A.', sources: [{ id: 's', title: 't', text }] }, { extract: whole, adjudicate: judge('contradicted', [{ source_id: 's', quote: 'The export queue shall keep each draft for 30 days.', role: 'conflicts' }]), allowStrong: false, deliberation: 'off' });
    expect(r.claims[0].verdict).toBe('contradicted');
  });
});

describe('V07: a dropped exception or condition is named', () => {
  const named = (c: { provenance: { qualifiers: { status: string; source_text: string | null }[]; checks: { detail: string }[] } }, clause: string) =>
    c.provenance.qualifiers.some((q) => q.status === 'dropped' && q.source_text === clause) && c.provenance.checks.some((k) => k.detail === `dropped: ${clause}`);

  it('a reworded answer without its "unless" clause, read as "not in the sources" by the model', async () => {
    const c = (await run('Example\'s export queue must notify the project owner within 15 minutes when a render fails.', SPEC, judge('unsupported'))).claims[0];
    expect(c.verdict).toBe('unsupported');
    expect(c.failure_reason).toBe('qualifier_loss');
    expect(named(c, 'unless the workspace is offline')).toBe(true);
  });

  it('an opening "Except for …" clause', async () => {
    const c = (await run('The asset library must keep each upload for 45 days.', SPEC, judge('unsupported'))).claims[0];
    expect(c.failure_reason).toBe('qualifier_loss');
    expect(named(c, 'Except for plugins')).toBe(true);
  });

  it('every number the claim states must be in the sentence', () => {
    expect(droppedConditionIn('The export queue must notify the project owner within 20 minutes when a render fails.', SRC)).toBeNull();
  });

  it('a clause that only points elsewhere is not a condition', () => {
    expect(droppedConditionIn('The review portal must lock a comment after 5 failed attempts.', SRC)).toBeNull();
  });

  it('an answer that states the condition in other words did not drop it', async () => {
    const answer = 'The export queue must notify the project owner within 15 minutes when a render fails, as long as the workspace is not offline.';
    const extract: Extractor = async () => ({ ok: true, candidates: [{ text: 'The export queue must notify the project owner within 15 minutes when a render fails.', answer_quote: answer, claim_type: 'factual', material: true }] as never, cost: [], model: 'x', prompt_version: 'x' });
    const r = await runEngine({ question: 'q', answer, sources: [{ id: 'spec', title: 'Specification', text: SPEC }] }, { extract, adjudicate: judge('unsupported'), allowStrong: false, deliberation: 'off' });
    expect(r.claims[0].failure_reason).not.toBe('qualifier_loss');
  });

  it('a claim supported by another passage keeps its support', async () => {
    const text = `${SPEC}\n\nEX-0200: The export queue shall notify the project owner within 15 minutes when a render fails.`;
    const quote = 'EX-0200: The export queue shall notify the project owner within 15 minutes when a render fails.';
    const extract: Extractor = async () => ({ ok: true, candidates: [{ text: 'The export queue notifies the project owner within 15 minutes when a render fails.', answer_quote: 'x', claim_type: 'factual', material: true }] as never, cost: [], model: 'x', prompt_version: 'x' });
    const r = await runEngine({ question: 'q', answer: 'The export queue notifies the project owner within 15 minutes when a render fails.', sources: [{ id: 'spec', title: 'Specification', text }] }, { extract, adjudicate: judge('supported', [{ source_id: 'spec', quote, role: 'supports' }]), allowStrong: false, deliberation: 'off' });
    expect(r.claims[0].verdict).toBe('supported');
  });
});
