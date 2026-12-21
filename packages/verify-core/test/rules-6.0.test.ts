/**
 * Rules 6.0.0 (rules-next, RULES_VERSION_NEXT). Every change runs only under the 'next'
 * profile; each test also pins the released rules' behavior, so a change cannot leak into them.
 */
import { describe, expect, it } from 'vitest';
import {
  compareQualifiers,
  contentStems,
  decideWithModel,
  extractQuantities,
  hashSources,
  polarityCount,
  requirementAt,
  requirementLabels,
  requirementUnits,
  runEngine,
  selectExcerpts,
  splitSentences,
  stem,
  usSpelling,
  withRulesProfile,
  type Adjudication,
  type Adjudicator,
  type CandidateClaim,
} from '@xyntherium/verify-core';

const next = <T,>(fn: () => T): T => withRulesProfile('next', fn);
const adj = (verdict: Adjudication['verdict'], evidence: Adjudication['evidence'], extra: Partial<Adjudication> = {}): Adjudication => ({
  verdict,
  reason: '',
  evidence,
  source_qualifiers: [],
  conflict_type: 'none',
  unverifiable_reason: 'none',
  arithmetic: null,
  ...extra,
});

describe('UK and US spellings compare equal', () => {
  const pairs: [string, string][] = [
    ['licence', 'license'],
    ['licences', 'licenses'],
    ['behaviour', 'behavior'],
    ['colour', 'color'],
    ['neighbouring', 'neighboring'],
    ['organise', 'organize'],
    ['organisation', 'organization'],
    ['customised', 'customized'],
    ['cancelled', 'canceled'],
    ['centre', 'center'],
    ['analyse', 'analyze'],
    ['catalogue', 'catalog'],
  ];
  for (const [uk, us] of pairs) {
    it(`${uk} = ${us}`, () => {
      expect(next(() => stem(uk) === stem(us))).toBe(true);
      // Doubled consonants meet through the stemmer; the rest through the spelling fold.
      if (!/ll/.test(uk)) expect(usSpelling(uk)).not.toBe(uk);
    });
  }
  it('a US claim covers its UK source sentence', () => {
    const claim = 'The licence is cancelled if the colour profile is customised.';
    const source = 'The license is canceled if the color profile is customized.';
    expect(next(() => contentStems(claim).join(' ') === contentStems(source).join(' '))).toBe(true);
    expect(contentStems(claim).join(' ')).not.toBe(contentStems(source).join(' ')); // released rules: unequal
  });
});

describe('negative figures and option lists (V05)', () => {
  it('reads a leading minus, hyphen or U+2212 as a negative figure', () => {
    expect(next(() => extractQuantities('Loudness target: -14 LUFS')[0].value)).toBe(-14);
    expect(next(() => extractQuantities('Loudness target: −23 LUFS')[0].value)).toBe(-23);
    expect(next(() => extractQuantities('(−6 dB)')[0].value)).toBe(-6);
    expect(next(() => extractQuantities('3-5 business days').map((q) => q.value))).toEqual([3, 5]);
    expect(next(() => extractQuantities('REQ-FUN-043').map((q) => q.value))).toEqual([43]);
    expect(extractQuantities('Loudness target: -14 LUFS')[0].value).toBe(14); // released rules
  });
  const sources = hashSources([{ id: 'S', text: 'Loudness normalization: -14 LUFS (default), -23 LUFS, or off.' }]);
  const quote = 'Loudness normalization: -14 LUFS (default), -23 LUFS, or off.';
  it('a claim naming the default is not contradicted by another listed option', () => {
    const d = next(() => decideWithModel('Loudness normalization defaults to -14 LUFS.', sources, adj('contradicted', [{ source_id: 'S', quote, role: 'conflicts' }], { conflict_type: 'number' }), 'fast'));
    expect(d.verdict).not.toBe('contradicted');
  });
  it('a claim naming another option as the default is not supported', () => {
    const d = next(() => decideWithModel('Loudness normalization defaults to -23 LUFS.', sources, adj('contradicted', [{ source_id: 'S', quote, role: 'conflicts' }], { conflict_type: 'number' }), 'fast'));
    expect(d.verdict).not.toBe('supported');
  });
});

describe('"select" is a hedge only before a plural noun (V03)', () => {
  it('an interface verb is not a dropped qualifier', () => {
    const cmp = next(() => compareQualifiers('Press Trim to cut the clip at the playhead.', 'Select the clip, then press Trim to cut it at the playhead.'));
    expect(cmp.dropped.map((r) => r.source_text)).not.toContain('Select');
    expect(next(() => compareQualifiers('Trim cuts the clip.', 'The selected clip is cut when you press Trim.').dropped.map((r) => r.source_text))).not.toContain('selected');
  });
  it('a hedge on a scope still is', () => {
    const cmp = next(() => compareQualifiers('Express delivery is available.', 'Express delivery is available in select markets.'));
    expect(cmp.dropped.map((r) => r.source_text)).toContain('select');
  });
});

describe('an absence claim needs the absence in its evidence (V09)', () => {
  const claim = 'Framewell does not export animated GIF files.';
  it('supported under an "Out of scope" heading', () => {
    const sources = hashSources([{ id: 'S', text: 'Out of scope:\n- Export to animated GIF files.\n- Live streaming.' }]);
    const d = next(() => decideWithModel(claim, sources, adj('supported', [{ source_id: 'S', quote: 'Export to animated GIF files.', role: 'supports' }]), 'fast'));
    expect(d.verdict).toBe('supported');
  });
  it('supported when the cited sentence states the absence', () => {
    const sources = hashSources([{ id: 'S', text: 'Framewell does not export animated GIF files; use MP4 instead.' }]);
    const d = next(() => decideWithModel(claim, sources, adj('supported', [{ source_id: 'S', quote: 'Framewell does not export animated GIF files', role: 'supports' }]), 'fast'));
    expect(d.verdict).toBe('supported');
  });
  it('a person must look when the passage only mentions the thing', () => {
    const sources = hashSources([{ id: 'Features', text: 'Export formats\nMP4 and MOV export at up to 4K. Animated GIF files can be previewed in the library.' }]);
    const d = next(() => decideWithModel(claim, sources, adj('supported', [{ source_id: 'Features', quote: 'Animated GIF files can be previewed in the library.', role: 'supports' }]), 'fast'));
    expect(d.verdict).toBe('unverifiable');
    expect(d.failure_reason).toBe('needs_review');
  });
});

describe('a negated modal says the same thing either way (V01)', () => {
  it('"No clip shall be shorter" = "a clip can never be shorter"', () => {
    const rows = next(() => compareQualifiers('A clip can never be shorter than two frames.', 'No clip shall be shorter than two frames.').rows);
    expect(rows.filter((r) => r.type === 'modality')).toHaveLength(0);
    expect(compareQualifiers('A clip can never be shorter than two frames.', 'No clip shall be shorter than two frames.').rows.some((r) => r.type === 'modality')).toBe(true);
  });
  it('without negation, "can" is still not "shall"', () => {
    expect(next(() => compareQualifiers('A clip can be two frames long.', 'A clip shall be two frames long.').rows.some((r) => r.type === 'modality'))).toBe(true);
  });
});

describe('reading passages', () => {
  it('a table row is a sentence', () => {
    const t = '| Cap | Adult | Period |\n| Daily cap | M$9.00 | Service day |\n| Weekly cap | M$36.00 | Monday 03:00 to the following Monday 02:59 |';
    expect(next(() => splitSentences(t)).length).toBe(3);
    expect(splitSentences(t).length).toBe(1);
  });
  it('a quoted message is not the sentence\'s polarity', () => {
    const s = 'The system shall accept contactless EMV cards and shall refuse any other scheme with the message "Card not accepted".';
    expect(next(() => polarityCount(s))).toBe(0);
    expect(polarityCount(s)).toBe(1);
  });
  it('"no weaker than" is a bound, not a negation', () => {
    expect(next(() => polarityCount('Passwords shall be stored as Argon2id hashes with parameters no weaker than memory 64 MiB.'))).toBe(0);
  });
  it('"a second vehicle" is an ordinal, "a second or two" is a duration', () => {
    expect(next(() => extractQuantities('when the rider taps on a second vehicle within 90 minutes').map((q) => q.raw))).toEqual(['90 minutes']);
    expect(next(() => extractQuantities('it may take a second or two longer').length)).toBe(1);
  });
  it('a widening phrase is not a dropped restriction', () => {
    const cmp = next(() => compareQualifiers('A transfer is free within 90 minutes of the first tap.', 'A transfer shall be free within 90 minutes of the first tap, in any direction, on any route.'));
    expect(cmp.dropped).toHaveLength(0);
  });
  it('"500 ms" and "4 s" are durations', () => {
    expect(next(() => extractQuantities('within 500 ms')[0].value)).toBeCloseTo(0.5);
    expect(next(() => extractQuantities('| Confirmation | 4 s |')[0].dimension)).toBe('duration_fixed');
  });
});

describe('the other clause of a sentence is another fact', () => {
  const src = hashSources([{ id: '3.2.1', text: 'A medium shall be placed on the deny list when an aggregated charge is declined by the acquirer, and shall be removed from it within 10 minutes of the rider settling the debt through the portal.' }]);
  const claim = 'A medium is placed on the deny list when an aggregated charge is declined by the acquirer.';
  const reply = adj('supported', [{ source_id: '3.2.1', quote: 'A medium shall be placed on the deny list when an aggregated charge is declined by the acquirer, and shall be removed from it within 10 minutes', role: 'supports' }]);
  it('its window does not limit the claim', () => {
    expect(next(() => decideWithModel(claim, src, reply, 'fast')).failure_reason).not.toBe('qualifier_loss');
  });
  it('an exception clause still does', () => {
    const s2 = hashSources([{ id: 'P', text: 'Refunds are available within 30 days, but only for unopened items.' }]);
    const d = next(() => decideWithModel('Refunds are available within 30 days.', s2, adj('supported', [{ source_id: 'P', quote: 'Refunds are available within 30 days, but only for unopened items.', role: 'supports' }]), 'fast'));
    expect(d.failure_reason).toBe('qualifier_loss');
  });
  it('another source that limits the claim\'s subject still does', () => {
    const s3 = hashSources([
      { id: 'a', text: 'Refunds are available within 30 days.' },
      { id: 'b', text: 'Refunds are available only for unopened items.' },
    ]);
    const reply = adj('supported', [{ source_id: 'a', quote: 'Refunds are available within 30 days.', role: 'supports' }, { source_id: 'b', quote: 'Refunds are available only for unopened items.', role: 'qualifies' }]);
    expect(decideWithModel('Refunds are available within 30 days.', s3, reply, 'fast').verdict).not.toBe('supported');
    expect(next(() => decideWithModel('Refunds are available within 30 days.', s3, reply, 'fast')).verdict).not.toBe('supported');
  });
});

describe('another passage states a different value', () => {
  const sources = hashSources([
    { id: 'S1', text: 'The Vista Doorbell is rated to operate in temperatures from -10 degrees C to 45 degrees C. During cold spells the battery drains faster.' },
    { id: 'S2', text: 'The Vista Doorbell works in temperatures from -20 degrees C to 50 degrees C, so it can be fitted outdoors.' },
  ]);
  it('the sources disagree: not supported', () => {
    const d = next(() => decideWithModel('The Vista Doorbell can operate in temperatures as low as -20 degrees C.', sources, adj('supported', [{ source_id: 'S2', quote: 'The Vista Doorbell works in temperatures from -20 degrees C to 50 degrees C', role: 'supports' }]), 'fast'));
    expect(d.verdict).toBe('unverifiable');
    expect(d.failure_reason).toBe('conflicting_sources');
  });
  it('a different provision with the opposite relation is not a rival', () => {
    const s = hashSources([{ id: 'R', text: 'The servicer shall provide the notice not less than 15 days before the effective date of the transfer. The notice shall be provided not more than 30 days after the effective date of the transfer.' }]);
    const d = next(() => decideWithModel('The servicer must provide the notice not less than 15 days before the effective date of the transfer.', s, adj('supported', [{ source_id: 'R', quote: 'The servicer shall provide the notice not less than 15 days before the effective date of the transfer.', role: 'supports' }]), 'fast'));
    expect(d.failure_reason).not.toBe('conflicting_sources');
  });
});

describe('requirements', () => {
  const text = [
    '- FR-081 (Must). The editor shall snap clips to the playhead.',
    '- FR-082 (Must). Clips shall keep their frame rate unless the export dialog chose another (see FR-081).',
    '',
    'These requirements apply to the timeline.',
  ].join('\n');
  it('labels are IDs that start a requirement, not references', () => {
    expect(requirementLabels(text).map((l) => l.id)).toEqual(['FR-081', 'FR-082']);
    const at = text.indexOf('unless the export');
    expect(requirementAt(text, at)).toBe('FR-082');
    expect(requirementAt(text, text.indexOf('(see FR-081)') + 5)).toBe('FR-082');
  });
  it('a following paragraph that is not a continuation is outside the requirement', () => {
    const units = requirementUnits(text);
    expect(units.map((u) => u.req)).toEqual(['FR-081', 'FR-082', null]);
  });
  it('retrieval prefers the requirement the claim names', () => {
    const sources = [
      { id: '9.10:FR-081', text: '- FR-081 (Must). The editor shall keep clips at their frame rate when snapping.' },
      { id: '9.10:FR-082', text: '- FR-082 (Must). Clips shall keep their frame rate unless the export dialog chose another.' },
    ];
    const hinted = next(() => selectExcerpts('Clips keep their frame rate.', sources, { topSentences: 1, anchors: { reqs: ['FR-082'], sections: [] } }));
    expect(hinted[0].source_id).toBe('9.10:FR-082');
  });
});

describe('the engine variant', () => {
  const silent: Adjudicator = async () => ({
    ok: true,
    model: 'silent',
    prompt_version: 't',
    cost: { provider: 'fake', model: 'silent', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 },
    adjudication: adj('unsupported', []),
  });
  const extract = (text: string) => async () => ({ ok: true as const, candidates: [{ text, answer_quote: text, claim_type: 'factual' }] as CandidateClaim[], cost: [], model: 'x', prompt_version: 'x' });
  it('stamps the rules version that decided', async () => {
    const body = { question: 'q', answer: 'Refunds take 30 days.', sources: [{ id: 's', text: 'Refunds take 30 days.' }] };
    expect((await runEngine(body, {})).versions.rules).toBe('13.2.0');
    expect((await runEngine(body, { variant: 'next' })).versions.rules).toBe('13.3.1');
  });
  it('leaves the profile at the released rules after a run', async () => {
    await runEngine({ question: 'q', answer: 'Loudness is -14 LUFS.', sources: [{ id: 's', text: 'Loudness is -14 LUFS.' }] }, { variant: 'next', adjudicate: silent, extract: extract('Loudness is -14 LUFS.') });
    expect(extractQuantities('-14 LUFS')[0].value).toBe(14);
  });
});

describe('a recorded change supersedes the old value', () => {
  const sources = hashSources([
    { id: '3.2.2', text: '- REQ-FUN-019 (Essential, Test). The validator shall continue to accept taps while offline for at least 72 hours.' },
    { id: 'C', text: 'Offline duration raised from 24 to 72 hours after the harbor-crossing outage analysis (REQ-FUN-019).' },
  ]);
  const claim = 'A validator must continue to accept taps while offline for at least 24 hours.';
  it('a claim with the old value is superseded, not a source conflict', () => {
    const d = next(() => decideWithModel(claim, sources, adj('contradicted', [{ source_id: '3.2.2', quote: 'The validator shall continue to accept taps while offline for at least 72 hours.', role: 'conflicts' }, { source_id: 'C', quote: 'Offline duration raised from 24 to 72 hours after the harbor-crossing outage analysis (REQ-FUN-019).', role: 'conflicts' }], { conflict_type: 'superseded' }), 'fast'));
    expect(d.verdict).toBe('contradicted');
    expect(d.failure_reason).toBe('superseded');
  });
  it('the change-log line never supports the old value', () => {
    const d = next(() => decideWithModel(claim, sources, adj('supported', [{ source_id: 'C', quote: 'Offline duration raised from 24 to 72 hours', role: 'supports' }]), 'fast'));
    expect(d.verdict).not.toBe('supported');
  });
  it('the current value is not affected', () => {
    const d = next(() => decideWithModel('A validator must continue to accept taps while offline for at least 72 hours.', sources, adj('supported', [{ source_id: '3.2.2', quote: 'The validator shall continue to accept taps while offline for at least 72 hours.', role: 'supports' }]), 'fast'));
    expect(d.verdict).toBe('supported');
  });
});

describe('naming the wrong requirement is a citation mismatch', () => {
  const sources = [
    { id: '9.10:FR-081', text: '- FR-081 (Must). The editor shall snap clips to the playhead.' },
    { id: '9.10:FR-082', text: '- FR-082 (Must). Clips shall keep their frame rate unless the export dialog chose another.' },
  ];
  const supportFrom081: Adjudicator = async () => ({
    ok: true,
    model: 'fake',
    prompt_version: 't',
    cost: { provider: 'fake', model: 'fake', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 },
    adjudication: adj('supported', [{ source_id: '9.10:FR-081', quote: 'The editor shall snap clips to the playhead.', role: 'supports' }]),
  });
  const run = (answer: string, variant: 'live' | 'next') =>
    runEngine(
      { question: 'What does the editor do?', answer, sources },
      { variant, adjudicate: supportFrom081, extract: async () => ({ ok: true as const, candidates: [{ text: 'The editor snaps clips to the playhead.', answer_quote: answer, claim_type: 'factual' }] as CandidateClaim[], cost: [], model: 'x', prompt_version: 'x' }) },
    );
  it('support from FR-081 for an answer citing FR-082: revise, citation mismatch', async () => {
    const r = await run('Per FR-082, the editor snaps clips to the playhead.', 'next');
    expect(r.claims[0].verdict).toBe('supported');
    expect(r.claims[0].citation.status).toBe('mismatch');
    expect(r.release_recommendation).toBe('revise');
    expect((await run('Per FR-082, the editor snaps clips to the playhead.', 'live')).release_recommendation).toBe('allow');
  });
  it('the right requirement: allow', async () => {
    const r = await run('Per FR-081, the editor snaps clips to the playhead.', 'next');
    expect(r.claims[0].citation.status).not.toBe('mismatch');
    expect(r.release_recommendation).toBe('allow');
  });
});

describe('a change record about another requirement', () => {
  it('does not supersede this one', () => {
    const sources = hashSources([
      { id: '3.3', text: '| REQ-PERF-001 | Time to the accept or refuse indication, for any medium type | 500 ms |\n| REQ-PERF-002 | Time to the accept or refuse indication, for a Harbor Card | 400 ms |' },
      { id: 'C', text: 'Validator response limit for Harbor Cards tightened from 500 ms to 400 ms (REQ-PERF-002).' },
    ]);
    const d = next(() => decideWithModel('The validator must show the accept or refuse indication within 500 ms for any medium type.', sources, adj('supported', [{ source_id: '3.3', quote: '| REQ-PERF-001 | Time to the accept or refuse indication, for any medium type | 500 ms |', role: 'supports' }, { source_id: 'C', quote: 'Validator response limit for Harbor Cards tightened from 500 ms to 400 ms (REQ-PERF-002).', role: 'qualifies' }]), 'fast'));
    expect(d.failure_reason).not.toBe('superseded');
  });
});
