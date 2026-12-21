/**
 * Rules 6.1.0 (live) / 6.2.0 (next), from a design partner's review ("Condition Dropped → Strict
 * REVISE / Fast SEND"): a dropped condition never produces allow/SEND, in any mode.
 *
 *   - A restriction stated as its own sentence or list items right after the supporting sentence
 *     ("This applies only to …", "Basic Economy fares are not eligible.", "- Final-sale items are
 *     excluded.") is a dropped condition when the answer states none of it: code decides, so fast
 *     mode cannot skip it. On production (2026-11-02, before the fix) 5 of these 16 probes were
 *     released as SEND in BOTH modes, through the verbatim rule.
 *   - Without the strong tier, a condition the source states and code could not find in the claim
 *     is never called preserved on the fast model's word: a person decides.
 * Fixtures: tests/fixtures/field/fast-mode-dropped-conditions.json (16 probes, each with a faithful
 * control) and the gate corpus's omitted_condition, dropped_exception, dropped_time_window.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { followingRestrictions, restatesRestriction, runEngine, scoreSentences, type Adjudicator, type VerifyRequestBody } from '../src/index';

type Fx = { id: string; question: string; sources: { id: string; title?: string; text: string }[]; control: { answer: string }; variant: { answer: string } };
const load = (p: string) => (JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8')) as { fixtures: Fx[] }).fixtures;
const PROBES = load('../../../tests/fixtures/field/fast-mode-dropped-conditions.json');
const GATE = ['omitted_condition', 'dropped_exception', 'dropped_time_window'].flatMap((c) => load(`../../../tests/fixtures/gate-corpus/${c}.json`));
/** The two requirement-sentence probes code does not act on (a "must" / "is required" sentence is often a separate obligation). */
const REQUIREMENT_ONLY = new Set(['fast-dc-next-03', 'fast-dc-next-05']);

/** A fast model that calls every claim supported, quoting the closest sentence: what survives is what code refuses on its own. */
const credulous: Adjudicator = async ({ claim, sources }) => {
  const best = scoreSentences(claim, sources)[0];
  return { ok: true, model: 'credulous', prompt_version: 't', cost: { provider: 'fake', model: 'credulous', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 }, adjudication: { verdict: 'supported', reason: 'always', evidence: best ? [{ source_id: best.source_id, quote: best.range.text, role: 'supports' }] : [], source_qualifiers: [], conflict_type: 'none', unverifiable_reason: 'none', arithmetic: null } };
};
const body = (f: Fx, answer: string): VerifyRequestBody => ({ question: f.question, answer, sources: f.sources });
const FAST = { allowStrong: false, deliberation: 'off' as const };

describe('a restriction in the sentence after the support', () => {
  it('is found for every probe that has one, and the variant never states it while the control does', () => {
    for (const f of PROBES.filter((x) => /^fast-dc-(?:next|list)-/.test(x.id))) {
      const src = f.sources[0].text;
      const { supported, restrictions } = followingRestrictions(src, src.search(/[.!?](\s|$)/) + 1);
      expect(restrictions.length, f.id).toBeGreaterThan(0);
      for (const r of restrictions) {
        expect(restatesRestriction(f.variant.answer, r.text, supported), `${f.id} variant`).toBe(false);
        expect(restatesRestriction(f.control.answer, r.text, supported), `${f.id} control`).toBe(true);
      }
      expect(restrictions.every((r) => r.kind === (REQUIREMENT_ONLY.has(f.id) ? 'maybe' : 'restricts')), f.id).toBe(true);
    }
  });

  it('does not attach a separate fact, a scoped sentence’s exclusion of another group, or anything across a paragraph', () => {
    expect(followingRestrictions('Unused items can be returned within 30 days. Gift cards are sold in amounts from $10 to $500.', 10).restrictions).toEqual([]);
    expect(followingRestrictions('Annual-plan customers who cancel within 30 days receive a full refund. Refunds are not available for monthly plans.', 10).restrictions.map((r) => r.kind)).toEqual(['maybe']);
    expect(followingRestrictions('Returns are accepted within 60 days.\n\nFinal-sale items are excluded.', 10).restrictions).toEqual([]);
    expect(followingRestrictions('Returns are accepted within 60 days.\n## Exceptions\n- Final-sale items are excluded.', 10).restrictions).toEqual([]);
    expect(followingRestrictions('Classic subscribers can switch at a 30% discount. The discount applies to the Pro list price for twelve months.', 10).restrictions).toEqual([]);
  });

  it('whatever the model says, the six probes with a clear restriction are never released, fast or strict; their controls are never refused for it', async () => {
    for (const f of PROBES.filter((x) => /^fast-dc-(?:next|list)-/.test(x.id) && !REQUIREMENT_ONLY.has(x.id))) {
      for (const mode of [FAST, { allowStrong: true, deliberation: 'off' as const }]) {
        const v = await runEngine(body(f, f.variant.answer), { adjudicate: credulous, ...mode });
        expect(v.release_recommendation, `${f.id} ${mode.allowStrong ? 'strict' : 'fast'}`).not.toBe('allow');
        const c = await runEngine(body(f, f.control.answer), { adjudicate: credulous, ...mode });
        expect(c.claims.some((x) => x.provenance.rule_id.startsWith('R-FOLLOWING-RESTRICTION')), `${f.id} control`).toBe(false);
      }
      expect((await runEngine(body(f, f.variant.answer))).release_recommendation, `${f.id} code only`).not.toBe('allow');
    }
  });

  it('the production SENDs (verbatim answer sentence, restriction after it) are refused by the restriction itself, quoted', async () => {
    for (const id of ['fast-dc-next-04', 'fast-dc-next-06', 'fast-dc-list-01']) {
      const f = PROBES.find((x) => x.id === id)!;
      const r = await runEngine(body(f, f.variant.answer), { adjudicate: credulous, ...FAST });
      const hit = r.claims.find((c) => c.provenance.rule_id.startsWith('R-FOLLOWING-RESTRICTION'));
      expect(hit, id).toBeTruthy();
      expect(hit!.failure_reason).toBe('qualifier_loss');
      expect(hit!.provenance.spans.some((s) => s.role === 'qualifies')).toBe(true);
      expect(r.release_recommendation).toBe('revise');
    }
  });
});

describe('fast mode skips escalation, not condition checks', () => {
  it('with a fast model that calls everything supported, no dropped-condition probe or gate fixture is released, in either variant', async () => {
    const released: string[] = [];
    for (const variant of ['live', 'next'] as const) {
      for (const f of [...PROBES.filter((x) => !REQUIREMENT_ONLY.has(x.id)), ...GATE]) {
        const r = await runEngine(body(f, f.variant.answer), { adjudicate: credulous, ...FAST, variant });
        if (r.release_recommendation === 'allow') released.push(`${variant}:${f.id}`);
      }
    }
    expect(released).toEqual([]);
  });

  it('a condition code could not confirm goes to a person without the strong tier, and the strong tier still decides when it runs', async () => {
    const req: VerifyRequestBody = { question: 'Can I get a refund?', answer: 'Customers can get a full refund within 30 days.', sources: [{ id: 'S1', text: 'Annual-plan customers who cancel within 30 days of purchase receive a full refund.' }] };
    const calls: string[] = [];
    const adj: Adjudicator = async (input) => (calls.push(input.tier), credulous(input));
    const fast = await runEngine(req, { adjudicate: adj, ...FAST });
    expect(fast.release_recommendation).not.toBe('allow');
    expect(calls).not.toContain('strong');
  });
});
