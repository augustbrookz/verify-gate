/**
 * The Verify pipeline, deterministic first and models second.
 *
 *   1. Extract candidate claims (an injected model extractor, or the
 *      sentence-level fallback), then Stage 2 and the coverage net in code.
 *   2. Per claim: code facts and code-only rules. Most verbatim support,
 *      verbatim qualifier loss, one-value contradictions, broken arithmetic
 *      and external comparisons end here, with no model call.
 *   3. Unresolved claims: a bounded excerpt goes to the fast adjudicator; its
 *      proposal is checked in code (rules.ts). If code cannot confirm, the
 *      strong adjudicator looks once.
 *   4. Optional deliberation may downgrade a verdict to unverifiable. It can
 *      never upgrade one.
 *   5. A hard per-request cost ceiling and deadline: claims that cannot be
 *      reached become unverifiable with the reason, and the result is partial.
 *
 * Model calls are injected, so the whole pipeline runs in tests, in CI and in
 * the benchmark harness with fake or recorded adjudicators.
 */
import { citationStatus, citedFor, parseCitations } from './citations';
import { answerUnits, coverageNet, fallbackCandidates, stage2, tokenNet, uncoveredTokens, type AcceptedClaim, type CandidateClaim, type RejectedClaim } from './claims';
import {
  CORE_VERSION,
  SCHEMA_VERSION,
  type ClaimResult,
  type CostLine,
  type OverallStatus,
  type ReleaseRecommendation,
  type VerdictCounts,
  type VerifyRequestBody,
  type VersionInfo,
} from './contract';
import { calibratedConfidence, type CalibrationTable } from './calibration';
import { closeCandidates, type CloseCandidate } from './candidates';
import { citedLocators, requirementAt, requirementIds, sourceLocator } from './locators';
import { ownDocumentNumbers } from './numbers';
import { withRulesProfile } from './profile';
import { RULES_VERSION_NEXT, RULES_VERSION_PREVIOUS } from './rules-version';

/**
 * The rules a caller gets without asking: 'live' (4.0.0) until 6.0.0 is released as the
 * default. The hosted service passes the variant the verify_rules_next flag selects.
 */
export const DEFAULT_RULES_VARIANT: 'live' | 'next' = 'live';
/** The rules version a run with the default variant is stamped with. */
export const DEFAULT_RULES_VERSION: string = (DEFAULT_RULES_VARIANT as string) === 'next' ? RULES_VERSION_NEXT : RULES_VERSION_PREVIOUS;
import { contentStems, coverage } from './text';
import { paragraphRange, pointerLabels } from './qualifiers';
import { decideRelease } from './release';
import { selectExcerpts, type Excerpt, type RetrievalHints } from './retrieve';
import { normalize } from './normalize';
import { clauseContext, instructionClause, sentenceAround, splitSentences } from './sentences';
import { conflictingSourcesLine, sourceName } from './presentation';
import { asSpan, codeFacts, decideByCode, decideWithModel, droppedConditionIn, followingRestrictions, hashSources, restatesRestriction, unresolved, type Adjudication, type Decision, type HashedSource, type Tier } from './rules';

export interface ExtractorOk {
  ok: true;
  candidates: CandidateClaim[];
  cost: CostLine[];
  model: string;
  prompt_version: string;
  cached?: boolean;
}
export interface ExtractorErr {
  ok: false;
  error: string;
  cost: CostLine[];
}
export type Extractor = (input: { question: string; answer: string; deadlineAt: number }) => Promise<ExtractorOk | ExtractorErr>;

export interface AdjudicatorRequest {
  claim: string;
  question: string;
  excerpts: Excerpt[];
  sources: HashedSource[];
  tier: Tier;
  /** Why a stronger tier is being asked (what code could not confirm). */
  hint: string | null;
  deadlineAt: number;
}
export type AdjudicatorResult =
  | { ok: true; adjudication: Adjudication; cost: CostLine; model: string; prompt_version: string }
  | { ok: false; error: 'timeout' | 'provider_error' | 'invalid_output' | 'rate_limited'; cost: CostLine | null; model: string };
export type Adjudicator = (req: AdjudicatorRequest) => Promise<AdjudicatorResult>;

export type DeliberationResult =
  | { ok: true; verdict: Decision['verdict']; agreement: number; votes: { provider: string; verdict: string }[]; cost: CostLine[]; model: string }
  | { ok: false; error: string; cost: CostLine[] };
export type Deliberator = (req: AdjudicatorRequest & { base: Decision }) => Promise<DeliberationResult>;

export interface EngineOptions {
  extract?: Extractor;
  adjudicate?: Adjudicator;
  deliberate?: Deliberator;
  /** off: never; escalation: only claims that stayed uncertain; all: every model-resolved claim. */
  deliberation?: 'off' | 'escalation' | 'all';
  allowStrong?: boolean;
  costCeilingCents?: number;
  /** Pre-call estimates used to stop BEFORE a call would cross the ceiling. */
  estimates?: { extract: number; fast: number; strong: number; deliberate: number };
  deadlineAt?: number;
  now?: () => number;
  concurrency?: number;
  calibration?: CalibrationTable | null;
  maxClaims?: number;
  promptVersions?: { extraction: string; adjudication: string };
  /**
   * Which rules decide. 'live': rules 4.0.0 (RULES_VERSION_PREVIOUS). 'next': rules 6.0.0
   * (RULES_VERSION), which the service turns on with the verify_rules_next flag: question- and requirement-aware retrieval, the entailment step for close passages,
   * "possible paraphrase" instead of a bare "not in the sources", fragments decided on their
   * answer sentence, and claims that name a requirement or section checked against it.
   */
  variant?: 'live' | 'next';
}

export interface EngineTelemetry {
  extraction: 'model' | 'cached' | 'fallback';
  claims: number;
  rejected: number;
  splits: number;
  coverage_added: number;
  /** Exact tokens (numbers, codes, dates, quantities) the extractor's claims left out (9.2.0). */
  tokens_dropped: number;
  /** Claims that had the answer's own words put back into them. */
  token_claims_spliced: number;
  /** Claims added because no claim could take the words. */
  token_claims_added: number;
  /** Tokens still stated by no claim after that; any makes the result partial. */
  tokens_unchecked: number;
  resolved_by: { code: number; model: number; deliberation: number };
  escalations: number;
  deliberations: number;
  discarded_quotes: number;
  model_calls: number;
  failures: Record<string, number>;
}

export interface EngineResult {
  claims: ClaimResult[];
  rejected_claims: RejectedClaim[];
  partial: boolean;
  partial_reasons: string[];
  overall_status: OverallStatus;
  release_recommendation: ReleaseRecommendation;
  release_reasons: string[];
  counts: VerdictCounts & { total: number; resolved_by_code: number };
  material_unsupported_claims: number[];
  qualifier_loss_detected: boolean;
  cost_lines: CostLine[];
  cost_cents: number;
  versions: VersionInfo;
  sources: HashedSource[];
  internal_scores: number[];
  telemetry: EngineTelemetry;
}

const DEFAULT_ESTIMATES = { extract: 0.2, fast: 0.15, strong: 1.6, deliberate: 12 };

function mergeCost(lines: CostLine[]): CostLine[] {
  const by = new Map<string, CostLine>();
  for (const l of lines) {
    const key = `${l.provider}|${l.model}`;
    const cur = by.get(key);
    if (cur) {
      cur.calls += l.calls;
      cur.input_tokens += l.input_tokens;
      cur.output_tokens += l.output_tokens;
      cur.cost_cents += l.cost_cents;
    } else by.set(key, { ...l });
  }
  return [...by.values()].map((l) => ({ ...l, cost_cents: Math.round(l.cost_cents * 10_000) / 10_000 }));
}

async function pool<T, R>(items: T[], n: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

export async function runEngine(input: VerifyRequestBody, opts: EngineOptions = {}): Promise<EngineResult> {
  const now = opts.now ?? Date.now;
  const deadlineAt = opts.deadlineAt ?? now() + 60_000;
  const ceiling = opts.costCeilingCents ?? 25;
  const est = opts.estimates ?? DEFAULT_ESTIMATES;
  const allowStrong = opts.allowStrong ?? true;
  const deliberation = opts.deliberation ?? 'off';
  const costs: CostLine[] = [];
  let spent = 0;
  const partialReasons = new Set<string>();
  const telemetry: EngineTelemetry = {
    extraction: 'fallback',
    claims: 0,
    rejected: 0,
    splits: 0,
    coverage_added: 0,
    tokens_dropped: 0,
    token_claims_spliced: 0,
    token_claims_added: 0,
    tokens_unchecked: 0,
    resolved_by: { code: 0, model: 0, deliberation: 0 },
    escalations: 0,
    deliberations: 0,
    discarded_quotes: 0,
    model_calls: 0,
    failures: {},
  };
  // Every synchronous call into the rules runs under this request's rules profile (profile.ts).
  const variant = opts.variant ?? DEFAULT_RULES_VARIANT;
  const R = <T,>(fn: () => T): T => withRulesProfile(variant, fn);
  const fail = (k: string) => (telemetry.failures[k] = (telemetry.failures[k] ?? 0) + 1);
  const charge = (lines: (CostLine | null | undefined)[]) => {
    for (const l of lines) {
      if (!l) continue;
      costs.push(l);
      spent += l.cost_cents;
      telemetry.model_calls += l.calls;
    }
  };
  const canSpend = (estimate: number) => spent + estimate <= ceiling;
  const timeLeft = () => deadlineAt - now();

  const sources = hashSources(input.sources ?? []);
  const question = input.question ?? '';
  const answer = input.answer ?? '';
  const requireCitations = !!input.options?.require_citations;
  const models = new Set<string>();
  const promptVersions = new Set<string>();

  // 1. Claims.
  let candidates: CandidateClaim[] | null = null;
  let origin: 'model' | 'fallback' = 'fallback';
  if (opts.extract) {
    if (!canSpend(est.extract)) {
      partialReasons.add('cost ceiling reached before claim extraction; used sentence-level claims');
    } else if (timeLeft() < 2_000) {
      partialReasons.add('deadline reached before claim extraction; used sentence-level claims');
    } else {
      const r = await opts.extract({ question, answer, deadlineAt });
      charge(r.cost);
      if (r.ok) {
        candidates = r.candidates;
        origin = 'model';
        telemetry.extraction = r.cached ? 'cached' : 'model';
        models.add(r.model);
        promptVersions.add(r.prompt_version);
      } else {
        fail(`extract:${r.error}`);
        partialReasons.add('claim extraction model unavailable; used sentence-level claims');
      }
    }
  }
  const s2 = R(() => stage2(answer, candidates ?? fallbackCandidates(answer), origin, opts.maxClaims ?? 60));
  const net = R(() => coverageNet(answer, s2.accepted));
  // 9.2.0: every number, code, date and quantity the answer states must be stated by a claim. One the
  // extractor generalized away ("one of the listed part numbers") is put back, in the answer's own words,
  // into the claim that generalized it or as a claim of its own, so it is checked like any other.
  // Pointers to the sources (their requirement IDs, section numbers and own document numbers) are checked
  // as citations, so they are not tokens a claim must state.
  const sourceLabels = {
    requirements: sources.flatMap((s) => requirementIds(`${s.id} ${s.title ?? ''}\n${s.text}`)),
    sections: sources.map((s) => sourceLocator(s).section).filter((x): x is string => !!x),
    documents: sources.flatMap((s) => ownDocumentNumbers(s)),
  };
  const tokens = R(() => tokenNet(answer, [...s2.accepted, ...net], sourceLabels));
  // 13.0.0: lists of instructions item by item, and labeled advice as written, in the answer's own words.
  const units = R(() => answerUnits(answer, tokens.claims));
  const accepted: AcceptedClaim[] = units.slice(0, opts.maxClaims ?? 60);
  // Over the limit only when the claims to check are (13.2.0: not when answerUnits merged several into fewer).
  if (units.length > accepted.length) partialReasons.add(`answer has more than ${opts.maxClaims ?? 60} claims; the rest were not checked`);
  // Fail closed: a token that still has no claim was not checked, and the result says which.
  const unchecked = R(() => uncoveredTokens(answer, accepted, sourceLabels));
  if (unchecked.length) {
    const named = [...new Set(unchecked.map((t) => `“${t.text}”`))];
    partialReasons.add(`the check did not cover ${named.slice(0, 5).join(', ')}${named.length > 5 ? ` and ${named.length - 5} more` : ''}: no claim states ${named.length === 1 ? 'it' : 'them'}`);
  }
  telemetry.claims = accepted.length;
  telemetry.rejected = s2.rejected.length;
  telemetry.splits = s2.splits;
  telemetry.coverage_added = net.length;
  telemetry.tokens_dropped = tokens.dropped.length;
  telemetry.token_claims_spliced = tokens.spliced;
  telemetry.token_claims_added = tokens.added;
  telemetry.tokens_unchecked = unchecked.length;

  // rules-next: the requirement IDs and section numbers the sources carry, so that a claim
  // naming one is checked against it (retrieval prefers it; support found elsewhere is re-checked).
  const next = variant === 'next';
  const knownReqs = new Set<string>(next ? sources.flatMap((s) => requirementIds(`${s.id} ${s.title ?? ''}\n${s.text}`)) : []);
  const knownSections = next ? sources.map((s) => sourceLocator(s).section).filter((x): x is string => !!x) : [];
  const anchorsOf = (...texts: (string | null | undefined)[]): { reqs: string[]; sections: string[] } => {
    const reqs = new Set<string>();
    const sections = new Set<string>();
    for (const t of texts) {
      if (!t) continue;
      const c = citedLocators(t);
      for (const r of c.reqs) if (knownReqs.has(r)) reqs.add(r);
      for (const sec of c.sections) if (knownSections.some((k) => k === sec || k.startsWith(`${sec}.`))) sections.add(sec);
    }
    return { reqs: [...reqs], sections: [...sections] };
  };
  /** Is this position inside a requirement or section the anchors name? */
  const inAnchors = (anchors: { reqs: string[]; sections: string[] }, sourceId: string, start: number): boolean => {
    const src = sources.find((s) => s.id === sourceId);
    if (!src) return false;
    const loc = sourceLocator(src);
    const req = loc.req ?? requirementAt(src.text, start);
    if (req && anchors.reqs.includes(req)) return true;
    return !!loc.section && anchors.sections.some((a) => loc.section === a || loc.section!.startsWith(`${a}.`));
  };

  type Call = (tier: Tier, hint: string | null, shown?: Excerpt[]) => Promise<AdjudicatorResult>;
  /** A model decision code fully confirmed: support with every material qualifier decided by code (or the strong tier). */
  const confirmedSupport = (d: Decision) =>
    d.verdict === 'supported' &&
    (d.resolved_by === 'code' ||
      /(?:^|:)R-MODEL-SUPPORTED-(?:VERIFIED|STRONG-CONFIRMED)$/.test(d.rule_id) ||
      // Fast-mode support where the only points code could not decide are conditions the claim
      // adds (a narrower claim than its source), never an exclusive "only", a modality, an
      // entity, a negation or a value.
      (/(?:^|:)R-MODEL-SUPPORTED-FAST-CONFIRMED$/.test(d.rule_id) &&
        d.qualifiers
          .filter((q) => /judged preserved by the model/.test(q.note))
          .every((q) => ['condition', 'scope', 'time_range'].includes(q.type) && q.claim_text !== null && q.source_text === null && !/\b(?:only|exclusively|solely)\b/i.test(q.claim_text))));
  const supportText = (d: Decision) =>
    d.spans
      .filter((sp) => sp.role === 'supports')
      .map((sp) => {
        const src = sources.find((x) => x.id === sp.source_id);
        return src ? R(() => clauseContext(src.text, sp.start, sp.end)).text : sp.quote;
      })
      .join('\n');
  /** A decision whose model found no passage stating the claim (or could not decide). */
  const noPassage = (d: Decision) => d.resolved_by !== 'code' && (d.failure_reason === 'no_supporting_span' || d.failure_reason === 'model_abstained');
  const strongTier = (): Tier => (allowStrong ? 'strong' : 'fast');
  const affordable = (tier: Tier) => canSpend(tier === 'strong' ? est.strong : est.fast) && timeLeft() > (tier === 'strong' ? 5_000 : 3_000);
  /** Decide a model reply, finishing it at this tier (no further escalation). */
  const finish = (claimText: string, res: Extract<AdjudicatorResult, { ok: true }>, tier: Tier, facts: ReturnType<typeof codeFacts>): Decision => {
    let d = R(() => decideWithModel(claimText, sources, res.adjudication, tier, facts));
    if (d.escalate) d = tier === 'fast' ? finalizeWithoutStrong(d) : d;
    delete d.escalate;
    return d;
  };
  /** Excerpts that show the given sentences (and the next sentence, which may limit them) and nothing else. */
  const excerptsFor = (picks: { source: HashedSource; start: number; end: number }[], maxChars = 6_000): Excerpt[] => {
    const out: Excerpt[] = [];
    let used = 0;
    for (const p of picks) {
      const list = R(() => splitSentences(p.source.text));
      const i = list.findIndex((r) => r.end > p.start && r.start < p.end);
      if (i < 0) continue;
      let end = list[i].end;
      const following = list[i + 1];
      if (following && !/\n\s*\n/.test(p.source.text.slice(list[i].end, following.start))) end = following.end;
      const text = p.source.text.slice(list[i].start, end);
      if (used + text.length > maxChars) break;
      used += text.length;
      const range = { start: list[i].start, end, text };
      const ex = out.find((e) => e.source_id === p.source.id);
      if (ex) {
        if (!ex.ranges.some((r) => r.start < range.end && range.start < r.end)) ex.ranges.push(range);
      } else out.push({ source_id: p.source.id, title: p.source.title ?? null, retrieved_at: p.source.retrieved_at ?? null, ranges: [range] });
    }
    for (const e of out) e.ranges.sort((a, b) => a.start - b.start);
    return out;
  };

  /**
   * The entailment step (rules-next). The model found no passage stating the claim, but a source
   * sentence carries every figure and date the claim states and most of its key terms: perhaps
   * the same fact in other words. The model is shown that sentence alone and asked again; code
   * then checks the reply like any other (the quote must be in the source, every qualifier the
   * sentence attaches must be in the claim). Only code-confirmed outcomes are taken: support with
   * every material qualifier decided, a located dropped condition, a code-confirmed contradiction.
   * Anything else reports the sentence as a possible paraphrase: never "not in the sources" with
   * no passage when such a sentence exists.
   */
  const ENTAILMENT_HINT =
    'the passage shown shares the claim\'s figures and key terms and may state the same fact in other words. If it states the claim, quote it with role "supports" and list every qualifier it attaches; if the claim leaves out a condition it attaches, quote that condition with role "qualifies"';
  const entailmentStep = async (claimText: string, d: Decision, facts: ReturnType<typeof codeFacts>, call: Call): Promise<Decision> => {
    if (!noPassage(d)) return d;
    const cands = R(() => closeCandidates(claimText, sources, 2));
    if (!cands.length) return d;
    const tier = strongTier();
    if (affordable(tier)) {
      const r = await call(tier, ENTAILMENT_HINT, excerptsFor(cands));
      if (r.ok) {
        const e = finish(claimText, r, tier, facts);
        const supported = supportText(e);
        const covers = R(() => coverage(contentStems(claimText), contentStems(supported))) >= 0.7;
        const take =
          (confirmedSupport(e) && covers) ||
          (e.verdict === 'unsupported' && e.failure_reason === 'qualifier_loss' && e.spans.length > 0) ||
          (e.verdict === 'contradicted' && /CODE-CONFIRMED|TEMPLATE/.test(e.rule_id));
        if (take) {
          return {
            ...e,
            rule_id: `R-ENTAILMENT:${e.rule_id}`,
            checks: [...e.checks, { kind: 'span_match', result: e.verdict === 'supported' ? 'pass' : 'fail', detail: 'a source sentence carries the claim\'s figures and key terms; shown it alone, the model\'s quote was checked by code' }],
          };
        }
      }
    }
    return possibleParaphrase(d, cands[0]);
  };
  const possibleParaphrase = (d: Decision, c: CloseCandidate): Decision => ({
    ...d,
    verdict: 'unverifiable',
    failure_reason: 'possible_paraphrase',
    rule_id: 'R-POSSIBLE-PARAPHRASE',
    spans: [{ source_id: c.source.id, start: c.start, end: c.end, quote: c.text, match_type: 'exact', edit_distance: 0, role: 'qualifies', source_hash: c.source.hash }],
    context: { source_id: c.source.id, start: c.start, end: c.end },
    checks: [...d.checks, { kind: 'span_match', result: 'inconclusive', detail: `a source sentence carries the claim's figures and ${Math.round(c.coverage * 100)}% of its key terms, but no model confirmed it states the claim: possibly the same fact in other words` }],
    internal_score: Math.min(d.internal_score, 0.55),
  });

  /**
   * A claim that names a requirement or section (rules-next) is checked against it. When the
   * deciding passages all sit elsewhere and the claim is not supported, the model is shown the
   * named requirement or section alone. Its code-confirmed support is taken; a dropped condition
   * is reported only when it is in the named passage; otherwise a finding drawn from another
   * section is not reported as a dropped condition of the cited one.
   */
  const anchoredCheck = async (
    claimText: string,
    d: Decision,
    facts: ReturnType<typeof codeFacts>,
    anchors: { reqs: string[]; sections: string[] },
    call: Call,
  ): Promise<Decision> => {
    if (!anchors.reqs.length && !anchors.sections.length) return d;
    if (d.verdict === 'supported' || d.resolved_by === 'code' && d.verdict === 'contradicted') return d;
    const deciding = d.spans.filter((sp) => sp.role !== 'conflicts' || d.verdict === 'contradicted');
    if (deciding.length && deciding.some((sp) => inAnchors(anchors, sp.source_id, sp.start))) return d;
    // The named requirement's or section's sentences that share the claim's content, best first.
    const picks: { source: HashedSource; start: number; end: number; cov: number }[] = R(() => {
      const stems = contentStems(claimText);
      const out: { source: HashedSource; start: number; end: number; cov: number }[] = [];
      for (const src of sources) {
        for (const r of splitSentences(src.text)) {
          if (!inAnchors(anchors, src.id, r.start)) continue;
          const cov = coverage(stems, r.text);
          if (cov > 0) out.push({ source: src, start: r.start, end: r.end, cov });
        }
      }
      return out;
    });
    if (!picks.length) return d;
    picks.sort((a, b) => b.cov - a.cov);
    const tier = strongTier();
    if (!affordable(tier)) return d;
    const r = await call(tier, 'the claim names this requirement or section; judge it against these passages', excerptsFor(picks.slice(0, 6)));
    if (!r.ok) return d;
    const e = finish(claimText, r, tier, facts);
    const inside = (x: Decision) => x.spans.length > 0 && x.spans.every((sp) => inAnchors(anchors, sp.source_id, sp.start));
    const tag = (x: Decision): Decision => ({
      ...x,
      rule_id: `R-ANCHORED:${x.rule_id}`,
      checks: [...x.checks, { kind: 'span_match', result: x.verdict === 'supported' ? 'pass' : 'fail', detail: `decided against ${[...anchors.reqs, ...anchors.sections.map((sct) => `section ${sct}`)].join(', ')}, which the claim names` }],
    });
    if (confirmedSupport(e) && inside(e)) return tag(e);
    if (e.verdict === 'unsupported' && e.failure_reason === 'qualifier_loss' && inside(e)) return tag(e);
    if (e.verdict === 'contradicted' && /CODE-CONFIRMED|TEMPLATE/.test(e.rule_id) && inside(e)) return tag(e);
    // Never report a condition missing from the cited passage when it came from another one.
    if (d.failure_reason === 'qualifier_loss') {
      return {
        ...d,
        verdict: 'unverifiable',
        failure_reason: 'needs_review',
        rule_id: 'R-ANCHOR-ELSEWHERE',
        checks: [...d.checks, { kind: 'qualifiers', result: 'inconclusive', detail: `the condition was found outside ${[...anchors.reqs, ...anchors.sections.map((sct) => `section ${sct}`)].join(', ')}, which the claim names; the named passage did not settle the claim` }],
        internal_score: Math.min(d.internal_score, 0.55),
      };
    }
    return d;
  };

  // 2–4. Verdicts.
  const decideClaim = async (claim: Pick<AcceptedClaim, 'text'>, ctx: { sentence?: string | null } = {}): Promise<Decision> => {
    const facts = R(() => codeFacts(claim.text, sources));
    const byCode = sources.length ? R(() => decideByCode(claim.text, sources, facts)) : null;
    if (byCode) return byCode;
    if (!sources.length) {
      return { ...unresolved('provider_error', facts), verdict: 'unsupported', failure_reason: 'no_supporting_span', rule_id: 'R-NO-SOURCES', internal_score: 0.9 };
    }
    if (!opts.adjudicate) return { ...unresolved('provider_error', facts), failure_reason: 'not_adjudicated', rule_id: 'R-NOT-ADJUDICATED' };

    const sentence = ctx.sentence && ctx.sentence.trim() !== claim.text.trim() ? ctx.sentence : null;
    const anchors = next ? anchorsOf(claim.text, sentence) : { reqs: [], sections: [] };
    const hints: RetrievalHints = next ? { query: [question, sentence].filter(Boolean).join('\n') || null, anchors: anchorsOf(claim.text, sentence, question) } : {};
    const excerpts = R(() => selectExcerpts(claim.text, sources, hints));
    const call = async (tier: Tier, hint: string | null, shown: Excerpt[] = excerpts) => {
      const r = await opts.adjudicate!({ claim: claim.text, question, excerpts: shown, sources, tier, hint, deadlineAt });
      charge([r.cost]);
      if (r.ok) {
        models.add(r.model);
        promptVersions.add(r.prompt_version);
      } else fail(`${tier}:${r.error}`);
      return r;
    };

    if (!canSpend(est.fast)) return unresolved('cost_ceiling', facts);
    if (timeLeft() < 3_000) return unresolved('deadline', facts);
    let tier: Tier = 'fast';
    let res = await call('fast', null);
    if (!res.ok) {
      if (allowStrong && canSpend(est.strong) && timeLeft() > 5_000) {
        tier = 'strong';
        res = await call('strong', 'the fast adjudicator failed');
      }
      if (!res.ok) return unresolved(timeLeft() < 1_000 ? 'deadline' : 'provider_error', facts);
    }
    let decision = R(() => decideWithModel(claim.text, sources, res.adjudication, tier, facts));
    if (decision.escalate && tier === 'fast') {
      if (allowStrong && canSpend(est.strong) && timeLeft() > 5_000) {
        telemetry.escalations++;
        const strong = await call('strong', decision.escalate);
        if (strong.ok) {
          decision = R(() => decideWithModel(claim.text, sources, strong.adjudication, 'strong', facts));
        } else {
          decision = finalizeWithoutStrong(decision);
        }
      } else {
        if (allowStrong && !canSpend(est.strong)) partialReasons.add('cost ceiling reached; some claims were not escalated');
        decision = finalizeWithoutStrong(decision);
      }
    }
    delete decision.escalate;

    if (next) {
      decision = await anchoredCheck(claim.text, decision, facts, anchors, call);
      decision = await entailmentStep(claim.text, decision, facts, call);
    }

    // Deliberation can only move a verdict toward unverifiable.
    const wantsPanel =
      opts.deliberate &&
      (deliberation === 'all' || (deliberation === 'escalation' && (tier === 'strong' || decision.internal_score < 0.75 || decision.rule_id.includes('STRONG'))));
    if (wantsPanel && canSpend(est.deliberate) && timeLeft() > 20_000) {
      const d = await opts.deliberate!({ claim: claim.text, question, excerpts, sources, tier: 'strong', hint: null, deadlineAt, base: decision });
      charge(d.cost);
      telemetry.deliberations++;
      if (d.ok) {
        models.add(d.model);
        decision = reconcileDeliberation(decision, d);
      } else fail(`deliberate:${d.error}`);
    }
    return decision;
  };

  // A claim flagged for dropping a condition that its own answer clause states is a
  // fragment of that clause, split off by extraction (a model's, or code's clause
  // split): the answer did not drop the condition, the extracted claim did. Decide
  // the answer clause instead. Only the clause the claim sits in counts (a condition
  // in another clause of the answer does not), and every dropped condition must be
  // stated there (rules 2.0.0).
  const answerClauseCheck = async (claim: AcceptedClaim, d: Decision): Promise<Decision> => {
    if (d.verdict !== 'unsupported' || d.failure_reason !== 'qualifier_loss' || claim.answer_start === null || claim.answer_end === null) return d;
    const dropped = d.qualifiers.filter((q) => q.status === 'dropped' && q.source_text);
    if (!dropped.length) return d;
    const lower = (t: string) => normalize(t).toLowerCase().replace(/[.!?]+$/, '').trim();
    // In a list of instructions the clause is the lead-in and the claim's own item, never the other items (13.0.0).
    const clause = R(() => instructionClause(answer, claim.answer_start!, claim.answer_end!) ?? clauseContext(answer, claim.answer_start!, claim.answer_end!)).text.trim();
    if (!clause || lower(clause) === lower(claim.text)) return d;
    if (!dropped.every((q) => lower(clause).includes(lower(q.source_text!)))) return d;
    const redo = await decideClaim({ text: clause });
    return {
      ...redo,
      rule_id: `R-ANSWER-CLAUSE:${redo.rule_id}`,
      checks: [...redo.checks, { kind: 'qualifiers', result: 'pass', detail: `the answer clause states ${dropped.map((q) => `"${q.source_text}"`).join(', ')}, which the extracted claim lacked; decided on the clause` }],
    };
  };
  // An answer sentence that is a source sentence word for word cannot be contradicted by that
  // sentence or drop a condition it carries, whatever an extracted fragment of it looked like
  // (3.0.0): the sentence is what the reader sees. A claim from such a sentence that was not
  // supported is decided again on the sentence, and the sentence's verdict stands when it is
  // supported. A sentence that stops short of a source condition is still verbatim qualifier
  // loss, so the original finding stands when the sentence is not supported.
  const sentenceDecisions = new Map<string, Promise<Decision>>();
  const answerSentenceCheck = async (claim: AcceptedClaim, d: Decision): Promise<Decision> => {
    if (d.verdict === 'supported' || claim.answer_start === null || claim.answer_end === null || !sources.length) return d;
    const sentence = R(() => sentenceAround(answer, claim.answer_start!, claim.answer_end!)).text.trim();
    const lower = (t: string) => normalize(t).toLowerCase().replace(/[.!?]+$/, '').trim();
    if (!sentence || lower(sentence) === lower(claim.text)) return d;
    if (!R(() => codeFacts(sentence, sources)).whole) return d;
    let p = sentenceDecisions.get(sentence);
    if (!p) {
      p = decideClaim({ text: sentence });
      sentenceDecisions.set(sentence, p);
    }
    const redo = await p;
    if (redo.verdict !== 'supported') return d;
    return {
      ...redo,
      rule_id: `R-ANSWER-SENTENCE-VERBATIM:${redo.rule_id}`,
      checks: [...redo.checks, { kind: 'span_match', result: 'pass', detail: 'the answer sentence this claim was taken from is a source sentence word for word; decided on the sentence' }],
    };
  };
  /**
   * rules-next: a claim the extractor cut from an answer sentence ("The refund window is 30 days
   * of delivery." from "You can get a refund within 30 days of delivery for unopened items with
   * proof of purchase.") that found no passage, or lost a condition the sentence states, is
   * decided again on the sentence when a source sentence carries the answer sentence's figures
   * and key terms (or the sentence states the dropped condition). The sentence's verdict is taken
   * only when it is support code confirmed, covering most of the sentence: the sentence is what
   * the reader sees, and it cannot be supported while a part of it is not.
   */
  const FRAGMENT_REASONS = new Set(['no_supporting_span', 'possible_paraphrase', 'model_abstained', 'qualifier_loss', 'needs_review']);
  const fragmentSentenceCheck = async (claim: AcceptedClaim, d: Decision): Promise<Decision> => {
    if (d.verdict === 'supported' || d.verdict === 'contradicted' || !d.failure_reason || !FRAGMENT_REASONS.has(d.failure_reason)) return d;
    if (claim.answer_start === null || claim.answer_end === null || !sources.length) return d;
    const sentence = R(() => sentenceAround(answer, claim.answer_start!, claim.answer_end!)).text.trim();
    const lower = (t: string) => normalize(t).toLowerCase().replace(/[.!?]+$/, '').trim();
    if (!sentence || lower(sentence) === lower(claim.text)) return d;
    const trigger = R(() => {
      if (coverage(contentStems(claim.text), contentStems(sentence)) < 0.6) return false;
      const dropped = d.failure_reason === 'qualifier_loss' ? d.qualifiers.filter((q) => q.status === 'dropped' && q.source_text) : [];
      const statesDropped = dropped.length > 0 && dropped.every((q) => coverage(contentStems(q.source_text!), contentStems(sentence)) >= 0.5);
      return statesDropped || closeCandidates(sentence, sources, 1).length > 0;
    });
    if (!trigger) return d;
    let p = sentenceDecisions.get(sentence);
    if (!p) {
      p = decideClaim({ text: sentence }, { sentence });
      sentenceDecisions.set(sentence, p);
    }
    const redo = await p;
    if (!confirmedSupport(redo)) return d;
    const supported = supportText(redo);
    if (R(() => coverage(contentStems(sentence), contentStems(supported))) < 0.7) return d;
    return {
      ...redo,
      rule_id: `R-ANSWER-SENTENCE:${redo.rule_id}`,
      checks: [...redo.checks, { kind: 'span_match', result: 'pass', detail: 'the extracted claim is a fragment of its answer sentence; the sentence was decided and code confirmed its support' }],
    };
  };
  /**
   * A supported claim whose supporting sentence is restricted by the sentence or list items right
   * after it ("This applies only to …", "Basic Economy fares are not eligible.", "- Final-sale
   * items are excluded."), when the answer states none of it, dropped a condition (rules 6.1.0 /
   * 6.2.0, both variants, every mode): support is never released past a restriction the reader
   * of the answer would not see. Code decides this, so fast mode skipping the strong tier cannot
   * skip it.
   */
  /**
   * A claim that restates a source sentence without its exception or condition is a dropped
   * condition naming the clause (10.0.0, the owner's long-source brief of 2026-12-02, V07), whatever the
   * model made of it: "not in the sources", can't tell, or support. Not a claim already reported with
   * a named passage that conflicts with it or qualifies it, or one code contradicted.
   */
  const droppedConditionCheck = (claim: AcceptedClaim, d: Decision): Decision => {
    if (!sources.length) return d;
    if (d.verdict === 'contradicted' && d.spans.some((sp) => sp.role === 'conflicts')) return d;
    if (d.failure_reason === 'qualifier_loss' && d.qualifiers.some((q) => q.status === 'dropped' && !!q.source_text)) return d;
    if (d.verdict === 'unverifiable' && d.failure_reason !== 'model_abstained' && d.failure_reason !== 'possible_paraphrase' && d.failure_reason !== 'needs_review' && d.failure_reason !== 'not_adjudicated') return d;
    // The claim, or else the answer sentence it was taken from: an extractor may split "X must
    // notify Y within 56 minutes when Z fails" into fragments none of which covers the source
    // sentence, while the answer sentence restates it whole, without its clause.
    const sentenceText = claim.answer_start !== null && claim.answer_end !== null ? R(() => sentenceAround(answer, claim.answer_start!, claim.answer_end!)).text.trim() : null;
    const found = R(() => droppedConditionIn(claim.text, sources)) ?? (d.verdict !== 'supported' && sentenceText && sentenceText !== claim.text.trim() ? R(() => droppedConditionIn(sentenceText, sources)) : null);
    if (!found) return d;
    // The answer may state the condition in the claim's sentence or the next one, in other words
    // ("provided it is unopened" for "only if it is unopened"): then it did not drop it.
    if (claim.answer_start !== null && claim.answer_end !== null) {
      const around = R(() => sentenceAround(answer, claim.answer_start!, claim.answer_end!));
      const said = answer.slice(around.start, Math.min(answer.length, around.end + 250));
      if (coverage(found.clauseStems, contentStems(said)) >= 0.5) return d;
    }
    // A claim already supported keeps its support unless the supporting passage is that sentence.
    if (d.verdict === 'supported' && !d.spans.some((sp) => sp.role === 'supports' && sp.source_id === found.source.id && sp.start < found.end && sp.end > found.start)) return d;
    const mainStart = found.clauseStart > found.start + 2 ? found.start : found.clauseEnd;
    const mainEnd = found.clauseStart > found.start + 2 ? found.clauseStart : found.end;
    return {
      ...d,
      verdict: 'unsupported',
      failure_reason: 'qualifier_loss',
      rule_id: `R-DROPPED-CONDITION:${d.rule_id}`,
      resolved_by: 'code',
      spans: [asSpan(found.source, mainStart, mainEnd, 'supports'), asSpan(found.source, found.clauseStart, found.clauseEnd, 'qualifies')].filter((sp) => sp.end > sp.start),
      context: { source_id: found.source.id, start: found.start, end: found.end },
      qualifiers: [...d.qualifiers.filter((q) => q.status !== 'dropped'), { type: 'condition' as const, claim_text: null, source_text: found.clause, status: 'dropped' as const, material: true, note: 'an exception or condition the source sentence carries and the claim leaves out', proposed_by: 'code' as const }],
      checks: [...d.checks, { kind: 'qualifiers' as const, result: 'fail' as const, detail: `dropped: ${found.clause}` }],
      internal_score: Math.max(Math.min(d.internal_score, 0.9), 0.8),
    };
  };
  const followingRestrictionCheck = (d: Decision): Decision => {
    if (d.verdict !== 'supported' || !sources.length) return d;
    const found: { source: HashedSource; start: number; end: number; text: string }[] = [];
    for (const sp of d.spans.filter((x) => x.role === 'supports')) {
      const src = sources.find((x) => x.id === sp.source_id);
      if (!src) continue;
      const after = R(() => followingRestrictions(src.text, sp.end));
      for (const r of after.restrictions) {
        if (r.kind !== 'restricts' || found.some((f) => f.source.id === src.id && f.start === r.start)) continue;
        if (R(() => restatesRestriction(answer, r.text, after.supported))) continue;
        found.push({ source: src, start: r.start, end: r.end, text: r.text });
      }
    }
    if (!found.length) return d;
    return {
      ...d,
      verdict: 'unsupported',
      failure_reason: 'qualifier_loss',
      rule_id: `R-FOLLOWING-RESTRICTION:${d.rule_id}`,
      resolved_by: 'code',
      spans: [...d.spans.filter((x) => x.role === 'supports').slice(0, 1), ...found.slice(0, 2).map((f) => asSpan(f.source, f.start, f.end, 'qualifies'))],
      qualifiers: [...d.qualifiers, ...found.map((f) => ({ type: 'condition' as const, claim_text: null, source_text: f.text, status: 'dropped' as const, material: true, note: 'a restriction in the sentence after the supporting passage, which the answer does not state', proposed_by: 'code' as const }))],
      checks: [...d.checks, { kind: 'qualifiers' as const, result: 'fail' as const, detail: `dropped: the sentence after the supporting passage restricts it, and the answer does not say so (${found.map((f) => `"${f.text}"`).join('; ')})` }],
      internal_score: Math.min(d.internal_score, 0.9),
    };
  };
  const decisions = await pool(accepted, opts.concurrency ?? 6, async (claim): Promise<Decision> => {
    const sentence = next && claim.answer_start !== null && claim.answer_end !== null ? R(() => sentenceAround(answer, claim.answer_start!, claim.answer_end!)).text.trim() : null;
    const d = await answerClauseCheck(claim, await answerSentenceCheck(claim, await decideClaim(claim, { sentence })));
    // A fragment the extractor cut from an answer sentence is decided on the sentence: next since
    // 6.0.0, live since 8.0.0.
    return droppedConditionCheck(claim, followingRestrictionCheck(await fragmentSentenceCheck(claim, d)));
  });
  // An exception that only points elsewhere, carried by another claim of the answer (8.0.0 / 8.1.0).
  decisions.forEach((_, i) => {
    const r = R(() => exceptionCarried(i, decisions, sources));
    if (r) decisions[i] = followingRestrictionCheck(r);
  });
  // A claim that is a source sentence word for word (or after a lead-in that holds) is never
  // contradicted or unsupported without a named passage: a span the result quotes that conflicts with
  // it or qualifies it, or a qualifier row quoting what it drops or contradicts (10.0.0, the owner's long-source brief of 2026-12-02, V05). A model that says
  // otherwise and quotes nothing that is in the sources leaves it for a reader: can't tell, needs
  // review, with the passage the claim was found in. Never released as supported on this rule.
  decisions.forEach((d, i) => {
    if (d.verdict !== 'contradicted' && d.verdict !== 'unsupported') return;
    // Named: a quoted span that conflicts or qualifies, or a qualifier row that quotes the source
    // text the claim drops or contradicts ("who has not paid your invoice within the 7-day period").
    if (d.spans.some((sp) => sp.role === 'conflicts' || sp.role === 'qualifies')) return;
    if (d.qualifiers.some((q) => (q.status === 'dropped' || q.status === 'contradicted') && !!q.source_text)) return;
    const w = R(() => codeFacts(accepted[i].text, sources)).whole;
    if (!w || (w.match !== 'exact' && w.match !== 'normalized')) return;
    decisions[i] = {
      ...d,
      verdict: 'unverifiable',
      failure_reason: 'needs_review',
      rule_id: `R-VERBATIM-NO-NAMED-CONFLICT:${d.rule_id}`,
      spans: [asSpan(w.source, w.start, w.end, 'supports', w.match, w.distance)],
      checks: [
        ...d.checks,
        { kind: 'span_match', result: 'pass', detail: `the claim is in ${w.source.id} ${w.match === 'exact' ? 'word for word' : '(normalized)'}${w.leadIn ? ` after the lead-in "${w.leadIn}"` : ''}; it was found ${d.verdict}${d.failure_reason ? ` (${d.failure_reason})` : ''} without a quoted passage that conflicts with it, so it is left for review` },
      ],
      internal_score: Math.min(d.internal_score, 0.6),
    };
  });

  // rules-next: a claim whose answer sentence names a requirement or section (one the sources
  // carry) but whose support comes from elsewhere cites the wrong passage: a citation mismatch,
  // reported as such (the claim keeps its verdict; the answer is revised).
  const namedElsewhere = new Set<number>();
  if (next) {
    accepted.forEach((c, i) => {
      const d = decisions[i];
      if (d.verdict !== 'supported') return;
      const sentence = c.answer_start !== null && c.answer_end !== null ? R(() => sentenceAround(answer, c.answer_start!, c.answer_end!)).text : c.text;
      const named = anchorsOf(c.text, sentence);
      if (!named.reqs.length && !named.sections.length) return;
      const supports = d.spans.filter((sp) => sp.role === 'supports');
      if (!supports.length || supports.some((sp) => inAnchors(named, sp.source_id, sp.start))) return;
      // The supporting sentence itself naming the requirement agrees with the citation.
      const mentions = supports.some((sp) => {
        const src = sources.find((x) => x.id === sp.source_id);
        const line = src ? R(() => sentenceAround(src.text, sp.start, sp.end)).text : sp.quote;
        return named.reqs.some((r) => line.includes(r));
      });
      if (!mentions) namedElsewhere.add(i);
    });
  }

  // Assemble.
  const markers = R(() => parseCitations(answer, sources));
  const claims: ClaimResult[] = accepted.map((c, i) => {
    const d = decisions[i];
    if (d.failure_reason === 'cost_ceiling') partialReasons.add('cost ceiling reached; some claims were not checked');
    if (d.failure_reason === 'deadline') partialReasons.add('time limit reached; some claims were not checked');
    if (d.failure_reason === 'provider_error') partialReasons.add('a model provider failed; some claims were not checked');
    telemetry.resolved_by[d.resolved_by]++;
    telemetry.discarded_quotes += d.discarded_quotes;
    const cited = R(() => citedFor(answer, markers, c.answer_start, c.answer_end));
    const supportIds = d.spans.filter((s) => s.role === 'supports').map((s) => s.source_id);
    const cal = calibratedConfidence(opts.calibration ?? null, d.verdict, d.internal_score);
    return {
      index: i,
      text: c.text,
      claim_type: c.claim_type,
      material: c.material,
      answer_start: c.answer_start,
      answer_end: c.answer_end,
      verdict: d.verdict,
      failure_reason: d.failure_reason,
      resolved_by: d.resolved_by,
      calibrated_confidence: cal?.value ?? null,
      calibration_label: cal?.label ?? null,
      citation: { cited, status: namedElsewhere.has(i) ? 'mismatch' : d.verdict === 'supported' ? citationStatus(requireCitations, cited, supportIds) : requireCitations ? (cited.length ? 'mismatch' : 'missing') : 'not_required' },
      provenance: {
        spans: d.spans.map((sp) => ({ ...sp, source_name: sourceName(sources, sp.source_id) })),
        context: d.context,
        qualifiers: d.qualifiers,
        checks: d.checks,
        rule_id: d.rule_id,
        model_used: d.resolved_by !== 'code',
        models: d.resolved_by === 'code' ? [] : [...models],
        prompt_versions: d.resolved_by === 'code' ? [] : [...promptVersions],
        discarded_quotes: d.discarded_quotes,
      },
    };
  });

  const partial = partialReasons.size > 0;
  const release = R(() => decideRelease({
    claims,
    partial,
    requireCitations,
    thresholds: input.options?.thresholds,
    noSources: sources.length === 0 || sources.every((s) => !s.text.trim()),
  }));
  if (namedElsewhere.size && (release.release_recommendation === 'allow' || release.release_recommendation === 'cite_required')) {
    release.release_recommendation = 'revise';
    release.overall_status = 'issues_found';
    release.release_reasons = [...release.release_reasons.filter((r) => !/^every material claim is supported/.test(r)), `${namedElsewhere.size} claim(s) name a requirement or section other than the one their support comes from`];
  }
  // Sources that disagree are named as such in the summary, with both passages and their sources (13.0.0).
  for (const c of claims) if (c.material && c.failure_reason === 'conflicting_sources') release.release_reasons.push(`claim ${c.index + 1}: ${conflictingSourcesLine(c, sources)}`);
  const costLines = mergeCost(costs);
  return {
    claims,
    rejected_claims: s2.rejected,
    partial,
    partial_reasons: [...partialReasons],
    overall_status: release.overall_status,
    release_recommendation: release.release_recommendation,
    release_reasons: release.release_reasons,
    counts: { ...release.counts, resolved_by_code: claims.filter((c) => c.resolved_by === 'code').length },
    material_unsupported_claims: release.material_unsupported_claims,
    qualifier_loss_detected: release.qualifier_loss_detected,
    cost_lines: costLines,
    cost_cents: Math.round(spent * 10_000) / 10_000,
    versions: {
      schema: SCHEMA_VERSION,
      core: CORE_VERSION,
      extraction_prompt: opts.promptVersions?.extraction ?? 'none',
      adjudication_prompt: opts.promptVersions?.adjudication ?? 'none',
      rules: next ? RULES_VERSION_NEXT : RULES_VERSION_PREVIOUS,
      calibration: opts.calibration?.validated ? opts.calibration.version : null,
    },
    sources,
    internal_scores: decisions.map((d) => d.internal_score),
    telemetry,
  };
}

/**
 * A fast-tier decision that wanted a strong-tier look and could not get one.
 * Conservative verdicts stand. A pending "supported" stands on the fast
 * model's judgment for the qualifiers code could not decide, and says so.
 */
/**
 * A claim whose only failing check is an exception that points to another paragraph of the source
 * ("Except as specified in paragraph (h) of this AD: Comply with …") is supported when another of
 * the answer's claims is supported by that paragraph's own text: the answer tells the reader what
 * the exception says (8.0.0 / 8.1.0). An answer that states nothing from that paragraph still drops
 * the exception, and a claim with any other failing check keeps its verdict.
 */
/** Unsupported only for dropped conditions, with nothing else failing: what a pointer can release. */
function pointerOnly(d: Decision): boolean {
  if (d.verdict !== 'unsupported' || d.failure_reason !== 'qualifier_loss') return false;
  if (d.qualifiers.some((q) => q.status === 'contradicted' || (q.status === 'ambiguous' && q.material))) return false;
  return !d.checks.some((c) => c.result === 'fail' && c.kind !== 'qualifiers');
}

export function exceptionCarried(i: number, decisions: Decision[], sources: Pick<HashedSource, 'id' | 'text'>[]): Decision | null {
  const d = decisions[i];
  if (!pointerOnly(d)) return null;
  const support = d.spans.find((sp) => sp.role === 'supports');
  const src = support ? sources.find((x) => x.id === support.source_id) : undefined;
  if (!support || !src) return null;
  const dropped = d.qualifiers.filter((q) => q.status === 'dropped');
  if (!dropped.length) return null;
  const notes: string[] = [];
  for (const q of dropped) {
    if (!q.source_text) return null;
    // The phrase where the claim's passage has it; else its first place in the source.
    const ctx = d.context && d.context.source_id === src.id ? d.context : null;
    const inCtx = ctx ? src.text.slice(ctx.start, ctx.end).indexOf(q.source_text) : -1;
    const at = ctx && inCtx >= 0 ? ctx.start + inCtx : src.text.indexOf(q.source_text);
    if (at < 0) return null;
    const labels = pointerLabels(src.text, at);
    if (!labels) return null;
    const ranges = labels.map((l) => paragraphRange(src.text, l)).filter((r): r is [number, number] => r !== null);
    if (!ranges.length) return null;
    // A claim states the paragraph when its support is the paragraph's own text, and it is
    // supported, or flagged only for such a pointer itself; the claim itself counts too (9.0.0).
    const states = (o: Decision) => o.spans.some((sp) => sp.role === 'supports' && sp.source_id === src.id && ranges.some(([a, b]) => sp.start >= a && sp.end <= b));
    const by = decisions.findIndex((o, j) => states(o) && (j === i || o.verdict === 'supported' || pointerOnly(o)));
    if (by < 0) return null;
    notes.push(`"${q.source_text}" points to paragraph ${labels.map((l) => `(${l})`).join(', ')}, which ${by === i ? 'this claim' : `claim ${by + 1}`} states`);
  }
  return {
    ...d,
    verdict: 'supported',
    failure_reason: null,
    rule_id: `R-EXCEPTION-STATED:${d.rule_id}`,
    qualifiers: d.qualifiers.map((q) => (q.status === 'dropped' ? { ...q, status: 'preserved' as const, note: 'an exception that points to another paragraph, which the answer states' } : q)),
    checks: [...d.checks.filter((c) => !(c.kind === 'qualifiers' && c.result === 'fail')), { kind: 'qualifiers' as const, result: 'pass' as const, detail: notes.join('; ') }],
  };
}

function finalizeWithoutStrong(d: Decision): Decision {
  const out = { ...d, qualifiers: d.qualifiers.map((r) => ({ ...r })), internal_score: d.internal_score - 0.05 };
  delete out.escalate;
  // Without the strong tier (fast mode, or the strong call failed or was unaffordable), a
  // condition the source states and code could not find in the claim is never called preserved
  // on the fast model's word: a person decides (6.1.0 / 6.2.0). Fast mode skips escalation, not
  // condition checks.
  const unconfirmed = d.rule_id === 'R-MODEL-SUPPORTED-PENDING' ? out.qualifiers.filter((r) => r.status === 'ambiguous' && r.material && r.claim_text === null && r.source_text !== null && ['condition', 'scope', 'time_range', 'date', 'quantity'].includes(r.type)) : [];
  if (unconfirmed.length) {
    return {
      ...out,
      verdict: 'unverifiable',
      failure_reason: 'needs_review',
      rule_id: 'R-CONDITION-UNCONFIRMED',
      checks: [...out.checks, { kind: 'qualifiers', result: 'inconclusive', detail: `code could not confirm the claim keeps ${unconfirmed.map((r) => `"${r.source_text}"`).join(', ')}, and no stronger check ran` }],
      internal_score: Math.min(out.internal_score, 0.55),
    };
  }
  if (d.rule_id === 'R-MODEL-SUPPORTED-PENDING') {
    out.rule_id = 'R-MODEL-SUPPORTED-FAST-CONFIRMED';
    for (const r of out.qualifiers) {
      if (r.status === 'ambiguous' && r.material) {
        r.status = 'preserved';
        r.note = `${r.note}; judged preserved by the model (code could not decide)`;
      }
    }
  }
  return out;
}

export function reconcileDeliberation(base: Decision, d: Extract<DeliberationResult, { ok: true }>): Decision {
  const check = { kind: 'qualifiers' as const, result: 'inconclusive' as const, detail: `deliberation panel: ${d.votes.map((v) => `${v.provider}=${v.verdict}`).join(', ')}` };
  if ((base.verdict === 'supported' || base.verdict === 'contradicted') && d.verdict !== base.verdict) {
    return {
      ...base,
      verdict: 'unverifiable',
      failure_reason: 'deliberation_disagreement',
      rule_id: 'R-DELIBERATION-DOWNGRADE',
      resolved_by: 'deliberation',
      checks: [...base.checks, check],
      internal_score: Math.min(base.internal_score, 0.55),
    };
  }
  return { ...base, checks: [...base.checks, check] };
}
