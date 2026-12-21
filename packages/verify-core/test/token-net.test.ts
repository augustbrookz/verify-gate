/**
 * The token net (rules 9.2.0): every number, code, date and quantity the answer states must be stated
 * by at least one claim. A claim that generalizes one away ("one of the listed part numbers") is
 * repaired with the answer's own words, or the clause that holds the token becomes a claim; a token
 * that still has no claim makes the result partial, which is never released as supported.
 *
 * The case that prompted it (aviation set 3, av3-012) is pinned from the frozen run's own records in
 * tests/verify/aviation-av3-012.test.ts. These are the general cases: lists, ranges, mixed units,
 * dates, and what is deliberately not a token.
 */
import { describe, expect, it } from 'vitest';
import { spliceIntoClaim, tokenNet, uncoveredTokens, type AcceptedClaim } from '../src/claims';
import { runEngine, type Adjudicator, type Extractor } from '../src/engine';

const claim = (text: string, span?: [number, number]): AcceptedClaim => ({ text, claim_type: 'factual', material: true, answer_start: span?.[0] ?? null, answer_end: span?.[1] ?? null, origin: 'model' });
const dropped = (answer: string, claims: string[]) => uncoveredTokens(answer, claims.map((c) => claim(c))).map((t) => `${t.kind}:${t.text}`);

describe('what counts as stated', () => {
  it('a claim that repeats the answer states every token', () => {
    const a = 'The plan costs $1,100.50 per month for 5 users, includes 20 GB, and renews on March 4, 2027 under contract C-4471.';
    expect(dropped(a, [a])).toEqual([]);
  });

  it('the same value written another way is stated: separators, hyphens, unit words, date order', () => {
    expect(dropped('Inspect within 1,100 hours.', ['The inspection is due within 1100 hours.'])).toEqual([]);
    expect(dropped('There is a 30-day refund window.', ['Refunds are available for 30 days.'])).toEqual([]);
    expect(dropped('The discount is 20%.', ['The discount is 20 percent.'])).toEqual([]);
    expect(dropped('It takes effect on October 16, 2026.', ['It takes effect on 16 October 2026.'])).toEqual([]);
    expect(dropped('It applies to the Model PC-12/47E.', ['It applies to the PC-12/47E model.'])).toEqual([]);
    expect(dropped('Serial numbers 2001-2999 are affected.', ['Serial numbers 2001 through 2999 are affected.'])).toEqual([]);
  });

  it('a token is stated by any claim, not only the one for its sentence', () => {
    const a = 'Order RV-50731 shipped. Its total was $84.';
    expect(dropped(a, ['Order RV-50731 shipped and its total was $84.'])).toEqual([]);
  });
});

describe('what a generalizing claim leaves out', () => {
  it('a list of part numbers', () => {
    const a = 'The directive applies to engines with a blade having part number FK23411, FW15393, or LV11570 installed.';
    expect(dropped(a, ['The directive applies to engines with a blade having one of the listed part numbers installed.'])).toEqual(['code:FK23411', 'code:FW15393', 'code:LV11570']);
  });

  it('a list of models, a serial range and a document number', () => {
    const a = 'AD CF-2026-39 applies to Model A350-941 and A350-1041 airplanes, serial numbers 2001 through 2999.';
    expect(dropped(a, ['The directive applies to certain A350 airplanes in a serial number range.'])).toEqual(['code:CF-2026-39', 'code:A350-941', 'code:A350-1041', 'number:2001', 'number:2999']);
  });

  it('a compliance time with mixed units', () => {
    const a = 'Do the inspection within 1,100 hours time-in-service or 12 months, whichever occurs first, and repeat it every 600 flight cycles.';
    expect(dropped(a, ['The inspection must be done within the stated compliance time and repeated at intervals.'])).toEqual(['quantity:1,100 hours', 'quantity:12 months', 'number:600']);
    // Half kept, half generalized: only what is missing is reported.
    expect(dropped(a, ['Do the inspection within 1,100 hours time-in-service or the calendar limit, whichever occurs first.', 'Repeat it every 600 flight cycles.'])).toEqual(['quantity:12 months']);
  });

  it('a value with two units, a torque and a clearance', () => {
    const a = 'Torque the bolt to 25 N·m (18 lb-ft) and set a 3.5 mm clearance.';
    expect(dropped(a, ['Torque the bolt to the specified value and set the clearance.'])).toEqual(['number:25', 'number:18', 'number:3.5']);
  });

  it('a date, an amount, a percentage and a count', () => {
    const a = 'From March 4, 2027 the plan costs $49 a month, 20% less for teams of 5 users or more.';
    expect(dropped(a, ['The plan’s price changes on a set date.', 'Teams above a size get a discount.'])).toEqual(['date:March 4, 2027', 'quantity:$49', 'quantity:20%', 'quantity:5 users']);
  });

  it('a different value is not the token: a number the claim changed is reported', () => {
    expect(dropped('Refunds are available within 30 days.', ['Refunds are available within 60 days.'])).toEqual(['quantity:30 days']);
    expect(dropped('It applies to part FW15393.', ['It applies to part FW15398.'])).toEqual(['code:FW15393']);
    expect(dropped('The fee is $1,100.', ['The fee is $1,000.'])).toEqual(['quantity:$1,100']);
  });

  it('a year inside a longer number is not that year', () => {
    expect(dropped('The limit was set in 2016.', ['The limit is 12016 units.'])).toEqual(['date:2016']);
    expect(dropped('Use bay 16.', ['Use bay 2016.'])).toEqual(['number:16']);
  });
});

describe('what is not a token', () => {
  it('a question asserts nothing', () => {
    expect(dropped('Did you buy it before March 3, 2026? Refunds are available within 30 days.', ['Refunds are available within 30 days.'])).toEqual([]);
  });

  it('a list marker that opens a sentence, and a citation marker', () => {
    expect(dropped('1. Open the app.\n2) Tap Settings.', ['Open the app.', 'Tap Settings.'])).toEqual([]);
    expect(dropped('Refunds take 5 days [2].', ['Refunds take 5 days.'])).toEqual([]);
    // A number that merely starts a sentence is still a token.
    expect(dropped('30 days is the refund window.', ['There is a refund window.'])).toEqual(['quantity:30 days']);
  });

  it('a pointer to the sources: a requirement ID or a cited section they carry, or their own document number', () => {
    const labels = { requirements: ['FR-082'], sections: ['3.2.4'], documents: ['2026-18-04'] };
    const not = (answer: string, claims: string[]) => uncoveredTokens(answer, claims.map((c) => claim(c)), labels).map((t) => `${t.kind}:${t.text}`);
    expect(not('Per FR-082, clips keep their frame rate.', ['Clips keep their frame rate.'])).toEqual([]);
    expect(not('Section 3.2.4 says the cap is daily.', ['The cap is daily.'])).toEqual([]);
    expect(not('AD 2026-18-04 requires an inspection.', ['The directive requires an inspection.'])).toEqual([]);
    // One the sources do not carry is a token like any other.
    expect(not('Per FR-999, clips keep their frame rate.', ['Clips keep their frame rate.'])).toEqual(['code:FR-999']);
    expect(not('Section 9.9 says the cap is daily.', ['The cap is daily.'])).toEqual(['number:9.9']);
    expect(not('It replaces AD 2020-06-16.', ['It replaces an earlier directive.'])).toEqual(['number:2020-06-16']);
    // The same digits used as a value, not as a cited section, are a token.
    expect(not('The gap is 3.2.4 on the gauge.', ['There is a gap.'])).toEqual(['number:3.2.4']);
  });
});

describe('putting a token back into the claim that generalized it', () => {
  const sentence = 'The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having part number (P/N) FK23411, FW15393, or LV11570, installed.';
  const general = 'The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having one of the listed part numbers installed.';
  const repaired = 'The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having part number (P/N) FK23411, FW15393, or LV11570, installed.';

  it('the claim keeps its own words up to the nearest words it shares with the answer, and takes the answer’s words between', () => {
    const from = sentence.indexOf('FK23411');
    const to = sentence.indexOf('LV11570') + 'LV11570'.length;
    expect(spliceIntoClaim(sentence, from, to, general)).toBe(repaired);
  });

  it('tokenNet replaces the generalizing claim: same number of claims, nothing dropped afterwards', () => {
    const other = claim('The directive was prompted by blade release events.');
    const r = tokenNet(sentence, [claim(general, [0, sentence.length]), other]);
    expect(r.dropped.map((t) => t.text)).toEqual(['FK23411', 'FW15393', 'LV11570']);
    expect([r.spliced, r.added]).toEqual([1, 0]);
    expect(r.claims.map((c) => c.text)).toEqual([repaired, other.text]);
    expect(r.claims[0].origin).toBe('coverage');
    expect(uncoveredTokens(sentence, r.claims)).toEqual([]);
  });

  it('a serial range and a compliance time go back the same way', () => {
    const a = 'The directive applies to Model PC-12/47E airplanes, serial numbers 2001 through 2999, certificated in any category.';
    const r = tokenNet(a, [claim('The directive applies to Model PC-12/47E airplanes in a serial number range, certificated in any category.', [0, a.length])]);
    expect(r.claims.map((c) => c.text)).toEqual(['The directive applies to Model PC-12/47E airplanes, serial numbers 2001 through 2999, certificated in any category.']);
    const b = 'Operators must inspect the fitting within 1,100 hours time-in-service or 12 months, whichever occurs first.';
    const rb = tokenNet(b, [claim('Operators must inspect the fitting within the stated compliance time, whichever occurs first.', [0, b.length])]);
    expect(rb.claims.map((c) => c.text)).toEqual(['Operators must inspect the fitting within 1,100 hours time-in-service or 12 months, whichever occurs first.']);
  });

  it('two lists generalized by two claims are each put back into their own claim', () => {
    const a = 'It applies to Model A350-941 and A350-1041 airplanes, and it requires replacing part number 70115B010001 or 70115B010002 before further flight.';
    const r = tokenNet(a, [claim('It applies to certain A350 airplanes.', [0, a.length]), claim('It requires replacing certain parts before further flight.', [0, a.length])]);
    expect(uncoveredTokens(a, r.claims)).toEqual([]);
    expect(r.dropped.map((t) => t.text)).toEqual(['A350-941', 'A350-1041', '70115B010001', '70115B010002']);
  });

  it('never invents: the words between the anchors are the answer’s, and a claim that does not line up is left alone', () => {
    const from = sentence.indexOf('FK23411');
    const to = sentence.indexOf('LV11570') + 'LV11570'.length;
    // No shared words near the list: no splice.
    expect(spliceIntoClaim(sentence, from, to, 'Certain engines are affected.')).toBeNull();
    // The claim has a long passage where the list would go: it is not thrown away.
    expect(spliceIntoClaim(sentence, from, to, 'The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having a part number that the manufacturer has identified in its service information as coming from the affected production batches and that is installed.')).toBeNull();
    const out = spliceIntoClaim(sentence, from, to, general)!;
    for (const word of out.match(/[A-Za-z0-9]+/g)!) expect(`${sentence} ${general}`).toContain(word);
  });
});

describe('when no claim can take the token', () => {
  it('the clause of the answer that holds it becomes a claim, in the answer’s words', () => {
    const a = 'Refunds go to the original payment method; store credit is issued within 14 days for orders over $200.';
    const r = tokenNet(a, [claim('Refunds go to the original payment method.', [0, 42])]);
    expect([r.spliced, r.added]).toEqual([0, 1]);
    expect(r.claims[1].text).toBe('Store credit is issued within 14 days for orders over $200.');
    expect(r.claims[1].origin).toBe('coverage');
    expect(uncoveredTokens(a, r.claims)).toEqual([]);
  });

  it('the whole sentence when it has one clause', () => {
    const a = 'Contact billing about invoice INV-20931 dated March 4, 2027.';
    const r = tokenNet(a, [claim('Billing can help with invoices.')]);
    expect(r.claims.map((c) => c.text)).toEqual(['Billing can help with invoices.', a]);
  });

  it('nothing dropped: the claims come back untouched, the same array', () => {
    const claims = [claim('Refunds are available within 30 days.')];
    const r = tokenNet('Refunds are available within 30 days.', claims);
    expect(r.claims).toBe(claims);
    expect([r.dropped.length, r.spliced, r.added]).toEqual([0, 0, 0]);
  });
});

describe('in the engine', () => {
  const cost = { provider: 'fake', model: 'fake', calls: 1, input_tokens: 0, output_tokens: 0, cost_cents: 0 };
  const extractOf = (claims: string[]): Extractor => async () => ({ ok: true, candidates: claims.map((text) => ({ text })), cost: [cost], model: 'fake', prompt_version: 't' });
  /** A judge that calls every claim supported and quotes the source sentence given. */
  const yes = (quote: string): Adjudicator => async () => ({ ok: true, model: 'fake', prompt_version: 't', cost, adjudication: { verdict: 'supported', reason: '', evidence: [{ source_id: 's', quote, role: 'supports' }], source_qualifiers: [], conflict_type: 'none', unverifiable_reason: 'none', arithmetic: null } });
  const SOURCE = 'This AD applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having part number (P/N) FK23411, FW15393, or LV11570, installed.';
  const general = 'The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having one of the listed part numbers installed.';
  const answerWith = (pn: string) => `The directive applies to all Model RB211 engines with a low-pressure compressor (LPC) blade having part number (P/N) FK23411, ${pn}, or LV11570, installed.`;
  const run = (answer: string, o: Partial<Parameters<typeof runEngine>[1]> = {}) => runEngine({ question: 'What does the directive apply to?', answer, sources: [{ id: 's', text: SOURCE }] }, { extract: extractOf([general]), adjudicate: yes(SOURCE), allowStrong: false, ...o });

  it('a changed part number in a generalized list is not released, in both rule sets, and the reason names it', async () => {
    for (const variant of ['live', 'next'] as const) {
      const r = await run(answerWith('FW15398'), { variant });
      expect(r.telemetry.tokens_dropped).toBe(3);
      expect(r.telemetry.token_claims_spliced).toBe(1);
      expect(r.claims).toHaveLength(1);
      expect(r.claims[0].text).toBe(answerWith('FW15398'));
      expect(r.claims[0].verdict).not.toBe('supported');
      expect(r.release_recommendation).toBe('revise');
      const row = r.claims[0].provenance.qualifiers.find((q) => q.status === 'contradicted');
      expect(row).toMatchObject({ claim_text: 'FW15398', source_text: 'FW15393', note: 'different part, model or document number', proposed_by: 'code' });
    }
  });

  it('the faithful answer with the same generalizing claim is still released', async () => {
    for (const variant of ['live', 'next'] as const) {
      const r = await run(answerWith('FW15393'), { variant });
      expect(r.telemetry.token_claims_spliced).toBe(1);
      expect(r.claims[0].text).toBe(answerWith('FW15393'));
      expect(r.claims[0].verdict).toBe('supported');
      expect(r.release_recommendation).toBe('allow');
      expect(r.partial).toBe(false);
    }
  });

  it('without the net the changed number passed: the generalized claim alone is supported', async () => {
    // What rules 9.0.0 did on av3-012, shown on the claim itself: nothing in it is wrong.
    const r = await runEngine({ question: 'q', answer: general, sources: [{ id: 's', text: SOURCE }] }, { extract: extractOf([general]), adjudicate: yes(SOURCE), allowStrong: false });
    expect(r.claims[0].verdict).toBe('supported');
    expect(r.release_recommendation).toBe('allow');
  });

  it('fail closed: a token that still has no claim makes the result partial, names the token, and is not released', async () => {
    const answer = `Refunds are available within 30 days. ${answerWith('FW15398')}`;
    // One claim allowed, and it is the first sentence: the list has no claim and cannot get one.
    const r = await runEngine({ question: 'q', answer, sources: [{ id: 's', text: `Refunds are available within 30 days. ${SOURCE}` }] }, { extract: extractOf(['Refunds are available within 30 days.']), adjudicate: yes('Refunds are available within 30 days.'), allowStrong: false, maxClaims: 1 });
    expect(r.partial).toBe(true);
    expect(r.telemetry.tokens_unchecked).toBeGreaterThan(0);
    expect(r.partial_reasons.join(' | ')).toContain('the check did not cover “RB211”, “FK23411”, “FW15398”, “LV11570”: no claim states them');
    expect(r.release_recommendation).toBe('human_review');
    expect(r.release_recommendation).not.toBe('allow');
    expect(r.overall_status).toBe('partial');
  });

  it('with no model the claims are the answer’s own sentences, so nothing is dropped', async () => {
    const r = await runEngine({ question: 'q', answer: answerWith('FW15393'), sources: [{ id: 's', text: SOURCE }] }, {});
    expect([r.telemetry.tokens_dropped, r.telemetry.token_claims_spliced, r.telemetry.token_claims_added, r.telemetry.tokens_unchecked]).toEqual([0, 0, 0, 0]);
  });
});
