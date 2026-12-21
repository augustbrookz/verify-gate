/**
 * Rules 12.0.0 / 12.1.0 (the owner's brief of 2026-12-02, the two follow-ups to 11.0.0).
 *
 * 1  The model-says-supported scope gap. Until this release, code's scope comparison only ran where
 *    code itself decided. A judge that answered "supported" carried a narrowed passage, a dropped
 *    condition or a superseded reading straight through to a release (q10-f8-ql-scope on the
 *    development set, q10-f7-ql-scope and s2-f5-ql-scope held out). Code now confirms scope on the
 *    model-supported path too, before any release.
 *
 * 2  The mirror of 11.0.0. Where a judge says a claim is not in the sources and quotes nothing,
 *    while code finds the one passage that states the claim's values, that passage decides through
 *    the ordinary support checks.
 *
 * The scope test has to be narrow, because a short extracted claim is a word-subset of its own
 * supporting sentence by construction. The cases below pin both directions: what it must catch, and
 * the three shapes it must leave alone (an inserted participle, a claim that stops early, and a
 * paraphrase that drops nothing).
 */
import { describe, expect, it } from 'vitest';
import { runEngine, type Adjudicator, type Extractor } from '../src/engine';
import { narrowingWords } from '../src/rules';

const cost = { provider: 'fake', model: 'fake', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 };
/** A judge that supports every claim, quoting the passage named. */
const supports = (quote: string, source = 'doc'): Adjudicator => async () =>
  ({ ok: true, model: 'fake', prompt_version: 'test', cost, adjudication: { verdict: 'supported', reason: 'fake', evidence: [{ source_id: source, quote, role: 'supports' }], source_qualifiers: [], conflict_type: 'none', unverifiable_reason: 'none', arithmetic: null } }) as never;
/** A judge that says the claim is not in the sources and quotes nothing: a design partner's V07 shape. */
const absent: Adjudicator = async () =>
  ({ ok: true, model: 'fake', prompt_version: 'test', cost, adjudication: { verdict: 'unsupported', reason: 'not in the sources', evidence: [], source_qualifiers: [], conflict_type: 'none', unverifiable_reason: 'none', arithmetic: null } }) as never;
const whole: Extractor = async ({ answer }) => ({ ok: true, candidates: [{ text: answer, answer_quote: answer, claim_type: 'factual', material: true }] as never, cost: [], model: 'x', prompt_version: 'x' });

const run = (answer: string, text: string, adjudicate: Adjudicator) =>
  runEngine({ question: 'What does the policy say?', answer, sources: [{ id: 'doc', title: 'Policy', text }] }, { extract: whole, adjudicate, allowStrong: false, deliberation: 'off' });
const one = async (answer: string, text: string, adjudicate: Adjudicator) => {
  const r = await run(answer, text, adjudicate);
  const c = r.claims[0] as unknown as { verdict: string; failure_reason: string | null; provenance: { rule_id: string } };
  return { verdict: c.verdict, reason: c.failure_reason, rule: c.provenance.rule_id, release: r.release_recommendation };
};

describe('narrowingWords: what counts as a narrower passage', () => {
  it('catches a restriction the claim drops', () => {
    expect(narrowingWords('Employees receive a travel allowance of 400 dollars each quarter.', 'Employees in the sales and customer success departments receive a travel allowance of 400 dollars each quarter.')).toEqual([
      'sales',
      'customer',
      'success',
      'departments',
    ]);
  });

  it('leaves an inserted participle alone', () => {
    // The aviation development set's AD 2026-17-11 summaries: "a solid-state relay USED in the
    // left-hand windshield heating system". An earlier draft read the claim's own following "in" as
    // the word opening a restriction and flagged a faithful summary.
    expect(
      narrowingWords(
        'It was prompted by a report that a solid-state relay in the left-hand windshield heating system may allow reverse current flow when in the OFF position.',
        'This AD was prompted by a report that a solid-state relay used in the left-hand windshield heating system may allow reverse current flow when in the OFF position.',
      ),
    ).toBeNull();
  });

  it('leaves a claim that simply stops early alone', () => {
    expect(narrowingWords('Employees receive a travel allowance.', 'Employees receive a travel allowance of 400 dollars each quarter, paid in arrears.')).toBeNull();
  });

  it('leaves a passage that adds nothing alone', () => {
    expect(narrowingWords('Employees receive a travel allowance each quarter.', 'Employees receive a travel allowance each quarter.')).toBeNull();
  });

  it('needs the skipped run to be one run, not scattered words', () => {
    expect(narrowingWords('Employees receive a travel allowance each quarter.', 'Salaried employees in Ireland receive a monthly travel allowance each quarter.')).toBeNull();
  });
});

describe('code confirms scope before a model-supported release', () => {
  const NARROWED = [
    'Section 2. Travel.',
    'Employees in the sales and customer success departments receive a travel allowance of 400 dollars each quarter.',
    'Claims are filed through the expense portal.',
  ].join('\n');

  it('a narrower passage does not release the wider claim, however sure the model is', async () => {
    const quote = 'Employees in the sales and customer success departments receive a travel allowance of 400 dollars each quarter.';
    const out = await one('Employees receive a travel allowance of 400 dollars each quarter.', NARROWED, supports(quote));
    expect(out).toMatchObject({ verdict: 'unsupported', reason: 'qualifier_loss', rule: 'R-SUPPORT-SCOPE-NARROWED' });
    expect(out.release).not.toBe('allow');
  });

  it('the words the claim dropped are named, so a reader can see what was lost', async () => {
    const quote = 'Employees in the sales and customer success departments receive a travel allowance of 400 dollars each quarter.';
    const r = await run('Employees receive a travel allowance of 400 dollars each quarter.', NARROWED, supports(quote));
    const checks = (r.claims[0] as unknown as { provenance: { checks: { detail: string }[] } }).provenance.checks;
    expect(checks.some((c) => /\bsales\b/.test(c.detail) && /narrower/.test(c.detail))).toBe(true);
  });

  it('the same claim is released when the passage really does state it', async () => {
    const text = ['Section 2. Travel.', 'Employees receive a travel allowance of 400 dollars each quarter.', 'Claims are filed through the expense portal.'].join('\n');
    const out = await one('Employees receive a travel allowance of 400 dollars each quarter.', text, supports('Employees receive a travel allowance of 400 dollars each quarter.'));
    expect(out.verdict).toBe('supported');
  });

  it('a dropped condition is not released either', async () => {
    const text = [
      'Section 4. Severance.',
      'An employee receives twelve weeks of severance if the employee has completed two years of continuous service.',
      'Payment is made in the following payroll cycle.',
    ].join('\n');
    const out = await one('An employee receives twelve weeks of severance.', text, supports('An employee receives twelve weeks of severance if the employee has completed two years of continuous service.'));
    expect(out.verdict).not.toBe('supported');
    expect(out.release).not.toBe('allow');
  });

  it('a newer passage covering the claim holds the older reading for a reader', async () => {
    const text = [
      'Policy 7, revision 1, effective January 1, 2025: the mileage rate is 58 cents per mile.',
      'Policy 7, revision 2, effective January 1, 2026, supersedes revision 1: the mileage rate is 67 cents per mile.',
    ].join('\n');
    const out = await one('The mileage rate is 58 cents per mile.', text, supports('Policy 7, revision 1, effective January 1, 2025: the mileage rate is 58 cents per mile.'));
    expect(out.verdict).not.toBe('supported');
    expect(out.release).not.toBe('allow');
  });

  it('an inserted participle in the passage is still a release (the aviation regression)', async () => {
    const text = [
      'This AD was prompted by a report that a solid-state relay used in the left-hand windshield heating system may allow reverse current flow when in the OFF position.',
      'The FAA is issuing this AD to prevent failure of the emergency windshield heat function.',
    ].join('\n');
    const claim = 'It was prompted by a report that a solid-state relay in the left-hand windshield heating system may allow reverse current flow when in the OFF position.';
    const out = await one(claim, text, supports(text.split('\n')[0]));
    expect(out.rule).not.toBe('R-SUPPORT-SCOPE-NARROWED');
  });
});

describe('an unquoted "not in the sources" loses to the passage that states the claim', () => {
  const SRS = [
    '# Retention specification',
    'FR-012: The export queue shall keep each draft snapshot for 30 days.',
    'Rationale: required by the data protection review.',
    'FR-013: For archival masters the retention period shall be 365 days.',
  ].join('\n');

  it('the passage decides, as it already did against an unquoted contradiction', async () => {
    const out = await one('The export queue keeps each draft snapshot for 30 days.', SRS, absent);
    expect(out.verdict).toBe('supported');
    expect(out.rule).toBe('R-VALUE-VERBATIM-OVER-UNQUOTED-ABSENCE');
  });

  it('it goes through the ordinary support checks: a dropped condition still refuses', async () => {
    const text = ['FR-012: The export queue shall keep each draft snapshot for 30 days, unless the project opts out of retention.', 'Rationale: required by the data protection review.'].join('\n');
    const out = await one('The export queue keeps each draft snapshot for 30 days.', text, absent);
    expect(out.verdict).not.toBe('supported');
    expect(out.release).not.toBe('allow');
  });

  it('a passage offering several values of the same kind states none of them', async () => {
    const text = ['FR-012: The export queue shall keep each draft snapshot for 30, 60 or 90 days.', 'Rationale: required by the data protection review.'].join('\n');
    const out = await one('The export queue keeps each draft snapshot for 30 days.', text, absent);
    expect(out.verdict).not.toBe('supported');
  });

  it('a claim with no passage stating it is still not in the sources', async () => {
    const out = await one('The export queue keeps each draft snapshot for 45 days.', SRS, absent);
    expect(out.verdict).not.toBe('supported');
    expect(out.release).not.toBe('allow');
  });
});
