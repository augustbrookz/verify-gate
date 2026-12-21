/**
 * Rules 11.0.0 / 11.1.0 (the owner's brief of 2026-12-02, after a design partner's V05 rerun on rules
 * 10.0.0): a contradiction that is itself unverified never outranks a value stated word for word.
 *
 * V05 as he reran it: the answer states a default value word for word from one requirement of a
 * source over 100,000 characters, the model's reply quotes that exact passage, and the claim still
 * came back unsupported with reason "unverified contradiction". 10.0.0's verbatim rule only reaches a
 * claim that IS a whole source sentence; his answer put the value in its own sentence, so nothing
 * held the contradiction back.
 *
 * None of his text is used. The pattern is reproduced synthetically here on small sources and in
 * bench/verify-answer/long-source/ on specifications over 100,000 characters.
 *
 *   1  a contradiction with no passage of its own loses to the passage that states the claim's values;
 *   2  a contradiction quoting the claim's own passage loses too;
 *   3  two verified passages are conflicting sources, both named, not "unsupported";
 *   4  everything that made a claim fail before still makes it fail: an option list, a range, another
 *      subject, a dropped condition, a real contradiction elsewhere in the document.
 */
import { describe, expect, it } from 'vitest';
import { runEngine, type Adjudicator, type Extractor } from '../src/engine';
import { hashSources, valueVerbatimSupport } from '../src/rules';
import { locateQuote } from '../src/spans';

const cost = { provider: 'fake', model: 'fake', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 };
const judge = (verdict: string, evidence: { source_id: string; quote: string; role: string }[] = []): Adjudicator => async () =>
  ({ ok: true, model: 'fake', prompt_version: 'test', cost, adjudication: { verdict, reason: 'fake', evidence, source_qualifiers: [], conflict_type: verdict === 'contradicted' ? 'number' : 'none', unverifiable_reason: 'none', arithmetic: null } }) as never;
const whole: Extractor = async ({ answer }) => ({ ok: true, candidates: [{ text: answer, answer_quote: answer, claim_type: 'factual', material: true }] as never, cost: [], model: 'x', prompt_version: 'x' });

/**
 * A specification of the shape V05 came from: one requirement states the default, and other passages
 * mention related or different values of the same unit. Over 150,000 characters, as the brief asks.
 */
function srs(): string {
  const lines = ['# Example audio specification', ''];
  const parts = ['timeline editor', 'export queue', 'audio mixer', 'caption studio', 'asset library', 'review portal', 'render farm', 'proxy cache'];
  for (let i = 1; i <= 900; i++) {
    const id = `FR-${String(i).padStart(3, '0')}`;
    if (i === 89) {
      lines.push(`${id}: The loudness normalization default shall be -14 LUFS integrated.`);
      lines.push('Rationale: matches the loudness target the major streaming platforms publish.');
    } else {
      lines.push(`${id}: The ${parts[i % parts.length]} shall keep each draft ${i % 2 ? 'version' : 'snapshot'} for ${(i % 90) + 10} days.`);
      lines.push(`Rationale: required by the data protection review of revision ${i}.`);
      lines.push(`Verification: inspection of the ${parts[i % parts.length]} configuration, revision ${i}.`);
    }
    lines.push('');
  }
  lines.push('FR-910: For archival masters the loudness normalization target shall be -23 LUFS integrated.', '');
  lines.push('FR-911: The loudness meter shall report integrated loudness between -70 LUFS and 0 LUFS.', '');
  lines.push('FR-912: The export queue shall apply loudness normalization, unless the project opts out.', '');
  return lines.join('\n');
}
const SRS = srs();
const SRC = hashSources([{ id: 'srs', title: 'Example audio specification', text: SRS }]);
/** The requirement's own words, as a model would quote them. */
const FR089 = 'FR-089: The loudness normalization default shall be -14 LUFS integrated.';
const run = (answer: string, adjudicate: Adjudicator, text = SRS) =>
  runEngine({ question: 'What is the loudness default?', answer, sources: [{ id: 'srs', title: 'Example audio specification', text }] }, { extract: whole, adjudicate, allowStrong: false, deliberation: 'off' });

describe('the synthetic V05 source', () => {
  it('is a long document that states the default once, with other values of the same unit elsewhere', () => {
    expect(SRS.length).toBeGreaterThan(150_000);
    expect(SRS.split('-14 LUFS').length - 1).toBe(1);
    expect(SRS).toContain('-23 LUFS');
    expect(SRS).toContain('between -70 LUFS and 0 LUFS');
  });
});

describe('V05: a value stated word for word beats an unverified contradiction', () => {
  it('the answer states the default in its own sentence, the model contradicts and quotes nothing', async () => {
    const c = (await run('The loudness normalization default is -14 LUFS integrated.', judge('contradicted', [{ source_id: 'srs', quote: 'The loudness default is -16 LUFS.', role: 'conflicts' }]))).claims[0];
    expect(c.verdict).toBe('supported');
    expect(c.provenance.rule_id).toBe('R-VALUE-VERBATIM-OVER-UNVERIFIED-CONTRADICTION');
    expect(c.failure_reason).toBeNull();
    // The passage it was read from is named, so a reader can check it.
    expect(c.provenance.spans.length).toBeGreaterThan(0);
    expect(SRS.slice(c.provenance.spans[0].start, c.provenance.spans[0].end)).toContain('-14 LUFS');
  });

  it('the same answer with the model quoting the very passage that states it', async () => {
    const c = (await run('The loudness normalization default is -14 LUFS integrated.', judge('contradicted', [{ source_id: 'srs', quote: FR089, role: 'conflicts' }]))).claims[0];
    expect(c.verdict).toBe('supported');
    expect(c.provenance.rule_id).toBe('R-VALUE-VERBATIM-OVER-UNVERIFIED-CONTRADICTION');
    expect(c.provenance.checks.some((k) => /does not outrank/.test(k.detail))).toBe(true);
  });

  it('and with the model saying it cannot settle it', async () => {
    const c = (await run('The loudness normalization default is -14 LUFS integrated.', judge('unverifiable'))).claims[0];
    expect(c.verdict).not.toBe('unsupported');
  });

  it('a claim that says more than any passage does is left for a reader, with the passage named', async () => {
    const c = (await run('The loudness normalization default is -14 LUFS integrated, which the product team chose in March.', judge('contradicted', [{ source_id: 'srs', quote: 'nothing of the sort is in here', role: 'conflicts' }]))).claims[0];
    expect(c.verdict).not.toBe('supported');
    expect(c.verdict).not.toBe('unsupported');
    expect(c.provenance.rule_id).toMatch(/^R-VALUE-VERBATIM-OVER-UNVERIFIED-CONTRADICTION/);
    expect(c.provenance.spans.some((s) => SRS.slice(s.start, s.end).includes('-14 LUFS'))).toBe(true);
  });

  it('two verified passages are conflicting sources with both named, never "unsupported"', async () => {
    const text = 'Loudness\n\nFR-001: The loudness normalization default shall be -14 LUFS integrated.\n\nOverride\n\nFR-002: The loudness normalization default is now -16 LUFS integrated for every project.';
    const c = (await run('The loudness normalization default is -14 LUFS integrated.', judge('contradicted', [{ source_id: 'srs', quote: 'FR-002: The loudness normalization default is now -16 LUFS integrated for every project.', role: 'conflicts' }]), text)).claims[0];
    expect(c.verdict).toBe('unverifiable');
    expect(c.failure_reason).toBe('conflicting_sources');
    expect(c.provenance.rule_id).toBe('R-VALUE-VERBATIM-RIVAL-PASSAGE');
    const quoted = c.provenance.spans.map((s) => text.slice(s.start, s.end));
    expect(quoted.some((q) => q.includes('-14 LUFS'))).toBe(true);
    expect(quoted.some((q) => q.includes('-16 LUFS'))).toBe(true);
  });
});

describe('what the rule must not release', () => {
  const contradicts = judge('contradicted', [{ source_id: 'srs', quote: 'not a sentence of the source', role: 'conflicts' }]);

  it('a claim naming a value the document gives as another option', async () => {
    const text = 'FR-001: The loudness normalization default shall be -14 LUFS (default), -23 LUFS, or off.';
    const c = (await run('The loudness normalization default is -23 LUFS.', contradicts, text)).claims[0];
    expect(c.verdict).not.toBe('supported');
    expect(valueVerbatimSupport('The loudness normalization default is -23 LUFS.', hashSources([{ id: 'srs', title: 't', text }]))).toBeNull();
  });

  it('a claim naming a value that only appears inside a range', () => {
    expect(valueVerbatimSupport('The loudness meter shall report integrated loudness of -70 LUFS.', SRC)).toBeNull();
  });

  it('a claim about another subject that happens to share the number', () => {
    expect(valueVerbatimSupport('The archival master default is -14 LUFS integrated.', SRC)).toBeNull();
  });

  it('a claim with a value the document does not state', async () => {
    const c = (await run('The loudness normalization default is -16 LUFS integrated.', contradicts)).claims[0];
    expect(c.verdict).not.toBe('supported');
    expect(valueVerbatimSupport('The loudness normalization default is -16 LUFS integrated.', SRC)).toBeNull();
  });

  it('a claim that states no value at all', () => {
    expect(valueVerbatimSupport('The export queue applies loudness normalization.', SRC)).toBeNull();
  });

  it('a claim whose polarity is the opposite of the passage', () => {
    expect(valueVerbatimSupport('The loudness normalization default shall not be -14 LUFS integrated.', SRC)).toBeNull();
  });

  it('a claim that drops the passage’s condition is still a dropped condition', async () => {
    const text = 'FR-001: The export queue shall apply loudness normalization at -14 LUFS, unless the project opts out.';
    const c = (await run('The export queue applies loudness normalization at -14 LUFS.', judge('unsupported'), text)).claims[0];
    expect(c.verdict).toBe('unsupported');
    expect(c.failure_reason).toBe('qualifier_loss');
    expect(c.provenance.qualifiers.some((q) => q.status === 'dropped' && q.source_text === 'unless the project opts out')).toBe(true);
  });

  it('a real contradiction the model quotes from the document still stands', async () => {
    const text = 'Plan A\n\nThe export queue shall keep each draft for 30 days.\n\nPlan B\n\nThe export queue shall keep each draft for 45 days.';
    const r = await runEngine({ question: 'q', answer: 'The export queue shall keep each draft for 45 days under Plan A.', sources: [{ id: 's', title: 't', text }] }, { extract: whole, adjudicate: judge('contradicted', [{ source_id: 's', quote: 'The export queue shall keep each draft for 30 days.', role: 'conflicts' }]), allowStrong: false, deliberation: 'off' });
    expect(r.claims[0].verdict).toBe('contradicted');
  });

  it('a claim of several sentences needs a passage for each value it states', () => {
    const both = 'The loudness normalization default is -14 LUFS integrated. The archival target is -30 LUFS integrated.';
    expect(valueVerbatimSupport(both, SRC)).toBeNull();
  });
});

describe('item 3: the dash, the unit and the case', () => {
  const dashes = { hyphen: '-14 LUFS', minus: '−14 LUFS', en: '–14 LUFS', em: '—14 LUFS', nonBreaking: '‑14 LUFS' };

  it('every dash the answer may carry locates the same passage of the source', () => {
    for (const [name, written] of Object.entries(dashes)) {
      const r = locateQuote(SRS, `The loudness normalization default shall be ${written} integrated.`);
      expect(r.ok, name).toBe(true);
      if (r.ok) expect(SRS.slice(r.span.start, r.span.end)).toBe('The loudness normalization default shall be -14 LUFS integrated.');
    }
  });

  it('every dash is read as the same quantity, so the value rule reaches the same passage', () => {
    for (const [name, written] of Object.entries(dashes)) {
      const s = valueVerbatimSupport(`The loudness normalization default is ${written} integrated.`, SRC);
      expect(s, name).not.toBeNull();
      if (s) expect(SRS.slice(s.start, s.end)).toContain('-14 LUFS');
    }
  });

  it('a quoted passage is located through unit spacing and letter case; the whole-claim rule is not', () => {
    const variants = ['-14 lufs', '-14LUFS', '-14  LUFS'];
    for (const v of variants) {
      const quote = `The loudness normalization default shall be ${v} integrated.`;
      expect(locateQuote(SRS, quote, { tolerateCaseAndUnitSpacing: true }).ok, v).toBe(true);
    }
    // Off by default: letting a case difference match a whole claim would release answers that are
    // held today (backlog RN-001-case-only-proper-noun), which is a change of its own.
    expect(locateQuote(SRS, 'The loudness normalization default shall be -14 lufs integrated.').ok).toBe(false);
  });

  it('a model’s quote written in lower case still lands on the passage, so its contradiction is weighed', async () => {
    const c = (await run('The loudness normalization default is -14 LUFS integrated.', judge('contradicted', [{ source_id: 'srs', quote: 'fr-089: the loudness normalization default shall be -14 lufs integrated.', role: 'conflicts' }]))).claims[0];
    expect(c.verdict).toBe('supported');
    expect(c.provenance.rule_id).toBe('R-VALUE-VERBATIM-OVER-UNVERIFIED-CONTRADICTION');
  });

  it('a copy of the document whose spacing differs still states the claim’s value', () => {
    // A Drive export against a local read: non-breaking spaces, a narrow no-break space before the
    // unit, curly quotes and CRLF line ends.
    const exported = SRS.replace(/-14 LUFS/, '-14 LUFS').replace(/\n/g, '\r\n').replace(/"/g, '”');
    const s = valueVerbatimSupport('The loudness normalization default is -14 LUFS integrated.', hashSources([{ id: 'srs', title: 't', text: exported }]));
    expect(s).not.toBeNull();
    if (s) expect(exported.slice(s.start, s.end)).toContain('LUFS');
  });

  it('a trailing citation the source does not carry is not quietly ignored', () => {
    expect(locateQuote(SRS, 'The loudness normalization default shall be -14 LUFS integrated. (FR-089)', { tolerateCaseAndUnitSpacing: true }).ok).toBe(false);
  });
});
