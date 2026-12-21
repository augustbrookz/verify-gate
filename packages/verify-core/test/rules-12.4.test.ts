/**
 * Rules 12.4.0 (live) / 12.5.0 (next), 2026-12-07: the h2h-v1 regression of 12.2.0. Two shapes 12.0.0 stopped
 * and 12.2.0 let through: a trailing ", following …" after a standing rule, and a trailing "and <requirement>"
 * sharing the claim's subject. Cases written for this test (none from a frozen set); the dev set is
 * bench-private/regress-dev.
 */
import { describe, expect, it } from 'vitest';
import { runEngine } from '../src/engine';
import { separateTail } from '../src/rules';

const PAGE = [
  'Juniper Print Shop: service policy.',
  'Rush orders are printed overnight, following a proof approved by the customer.',
  'Posters are laminated free and require an order of 20 or more.',
  'Banners ship flat, and are limited to 6 feet wide.',
  'Store credit is issued for misprints but cannot be exchanged for cash.',
  'The loyalty card gives 10% off and expires after a year.',
  'The second press was installed in 2024, following a rise in orders.',
  'Business cards come in a box of 250 and use recycled stock.',
  'Envelopes are sold in packs of 50, and most customers buy two.',
].join(' ');

async function decide(answer: string) {
  const r = await runEngine({ question: 'What is the service policy?', answer, sources: [{ id: 'S1', text: PAGE }], options: { require_citations: false } }, {});
  return r.claims[0];
}

describe('the h2h-v1 regression of 12.2.0 (12.4.0 / 12.5.0)', () => {
  it.each([
    ['Rush orders are printed overnight.', 'following a proof approved by the customer'],
    ['Posters are laminated free.', 'require an order of 20 or more'],
    ['Banners ship flat.', 'are limited to 6 feet wide'],
    ['Store credit is issued for misprints.', 'cannot be exchanged for cash'],
    ['The loyalty card gives 10% off.', 'expires after a year'],
  ])('"%s" drops "%s": unsupported, qualifier loss, decided in code', async (answer, cut) => {
    const c = await decide(answer);
    expect(c.verdict).toBe('unsupported');
    expect(c.failure_reason).toBe('qualifier_loss');
    expect(c.resolved_by).toBe('code');
    expect(c.provenance.qualifiers.some((q) => q.status === 'dropped' && q.source_text !== null && (q.source_text.includes(cut) || cut.includes(q.source_text.replace(/[.,]$/, ''))))).toBe(true);
  });

  it.each([
    ['The second press was installed in 2024.', 'background after a one-time past event'],
    ['Business cards come in a box of 250.', 'another fact about the subject after "and"'],
    ['Envelopes are sold in packs of 50.', 'another clause with its own subject'],
    ['Posters are laminated free and require an order of 20 or more.', 'nothing: the whole sentence'],
  ])('"%s" leaves out %s: still supported', async (answer) => {
    expect((await decide(answer)).verdict).toBe('supported');
  });

  it('reads ", following …" by the claim it follows, and a shared-subject limit as a condition', () => {
    expect(separateTail(', following a rise in orders', 'The second press was installed in 2024')).toBe(true);
    expect(separateTail(', following a proof approved by the customer', 'Rush orders are printed overnight')).toBe(false);
    expect(separateTail(', following a proof approved by the customer')).toBe(false);
    expect(separateTail(' and requires a signed form')).toBe(false);
    expect(separateTail(', and is available only to members')).toBe(false);
    expect(separateTail(' and use recycled stock')).toBe(true);
    expect(separateTail(', and most customers buy two')).toBe(true);
  });
});
