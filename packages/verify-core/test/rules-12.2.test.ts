/**
 * Rules 12.2.0 (live) / 12.3.0 (next), 2026-12-07: a claim found word for word in a source that stops short
 * of its own sentence has cut something off, and what it cuts off is a dropped condition unless code can
 * show it is separate. Cases written for this test (none from a frozen set); the dev set is
 * bench-private/cutoff-dev.
 */
import { describe, expect, it } from 'vitest';
import { runEngine } from '../src/engine';
import { cutOffConditions, separateTail } from '../src/rules';

const PAGE = [
  'Harbor Desk: service policy.',
  'Charging cables are lent for 4 hours, once a photo ID has been left at the front desk.',
  'Spare keys are cut for $6 at the hardware counter.',
  'Once a claim form is on file, replacement badges are printed within 2 days.',
  'Visitor passes cost $3, plus a refundable $10 deposit.',
  'Parcels are held for 21 days, and the front desk signs for them.',
  'Desk phones are answered until 7 pm, which covers most time zones.',
  'Printing costs 10 cents a page (see the price list).',
  'However, the lounge closes on public holidays.',
  'Lockers rent for $9 a week to help members keep gear on site.',
  'Bike racks are free, helmet hooks included.',
  'Updated March 2, 2026: guest wifi is free.',
  'The rooftop opened in 2025, following a vote by the members.',
  'Room bookings are refunded for guests who cancel within 48 hours.',
].join(' ');

async function decide(answer: string) {
  const r = await runEngine({ question: 'What is the service policy?', answer, sources: [{ id: 'S1', text: PAGE }], options: { require_citations: false } }, {});
  return r.claims[0];
}

describe('cut-off conditions (12.2.0 / 12.3.0)', () => {
  it.each([
    ['Charging cables are lent for 4 hours.', 'once a photo ID has been left at the front desk'],
    ['Spare keys are cut for $6.', 'at the hardware counter'],
    ['Replacement badges are printed within 2 days.', 'Once a claim form is on file'],
    ['Visitor passes cost $3.', 'plus a refundable $10 deposit'],
    ['Room bookings are refunded for guests.', 'who cancel within 48 hours'],
  ])('"%s" drops "%s": unsupported, qualifier loss, decided in code', async (answer, cut) => {
    const c = await decide(answer);
    expect(c.verdict).toBe('unsupported');
    expect(c.failure_reason).toBe('qualifier_loss');
    expect(c.resolved_by).toBe('code');
    // Named by the new row, or by an existing row inside the same cut-off part ("within 48 hours").
    expect(c.provenance.qualifiers.some((q) => q.status === 'dropped' && q.source_text !== null && (q.source_text.includes(cut) || cut.includes(q.source_text.replace(/[.,]$/, ''))))).toBe(true);
  });

  it.each([
    ['Parcels are held for 21 days.', 'another clause after ", and"'],
    ['Desk phones are answered until 7 pm.', 'an aside after ", which"'],
    ['Printing costs 10 cents a page.', 'a reference'],
    ['The lounge closes on public holidays.', 'a discourse marker'],
    ['Lockers rent for $9 a week.', 'a purpose'],
    ['Bike racks are free.', 'something included'],
    ['Guest wifi is free.', 'a dated label'],
    ['The rooftop opened in 2025.', 'background'],
    ['Charging cables are lent for 4 hours, once a photo ID has been left at the front desk.', 'the whole sentence'],
  ])('"%s" leaves out %s: still supported', async (answer) => {
    const c = await decide(answer);
    expect(c.verdict).toBe('supported');
  });

  it('reads only the claim\'s own sentence on its own line, never the sentence or heading before it', () => {
    const text = '# Pricing\n\nThe Team plan costs $49 a month. Overage is billed at 2 cents a request.';
    const at = text.indexOf('Overage');
    expect(cutOffConditions(text, at, text.indexOf('.', at), 'Overage is billed at 2 cents a request')).toEqual([]);
    const head = text.indexOf('The Team');
    expect(cutOffConditions(text, head, text.indexOf('.', head), 'The Team plan costs $49 a month')).toEqual([]);
  });

  it('tells a purpose from a restriction after "to", and an aside from a limiting relative clause', () => {
    expect(separateTail(' to help members keep gear on site')).toBe(true);
    expect(separateTail(' to addresses within 10 miles of the store')).toBe(false);
    expect(separateTail(', which covers most time zones')).toBe(true);
    expect(separateTail(' who cancel within 48 hours')).toBe(false);
    expect(separateTail(', following the first 30 days')).toBe(false);
    expect(separateTail(', following a vote by the members', 'The rooftop opened in 2025')).toBe(true);
    expect(separateTail(', gift cards not included')).toBe(false);
  });
});
