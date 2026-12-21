/**
 * The cross_check tool: one question to Xyntherium's multi-model panel (six independent
 * models), a synthesized answer, the consensus score and where the models disagreed. Hosted
 * server only, behind the verify_mcp_cross_check flag, paid plans only. Read-only: it answers,
 * it never acts. Its result is a measure of how much independent models agree, not a truth
 * verdict, and the description says so for the agent that decides whether to call it.
 */
export const CROSS_TOOL_NAME = 'cross_check';

export const CROSS_TOOL_DESCRIPTION =
  'Ask one question of independent AI models at once (Claude, GPT, Grok, Gemini and Perplexity; DeepSeek too when include_providers or providers_allow names it) and get back a synthesized answer, a consensus score, a confidence band and the points where the models disagreed. ' +
  'Use it when a single model’s answer would be acted on and a second, third and sixth opinion would change what you do: a factual claim with consequences, a recommendation, a figure you are about to quote without a source document. ' +
  'The result measures agreement between models, not truth: a consensus can be wrong, and disagreement is a warning light, not a verdict. Where a source document exists, prefer verify_answer, which checks against the document itself. ' +
  'Read-only and idempotent; it takes no action. One call is one question against your plan and costs more than a verify_answer check (several model calls).';

export const CROSS_LIMITS = { questionChars: 4_000 } as const;

export const CROSS_INPUT_SCHEMA = {
  type: 'object',
  properties: {
    providers_allow: { type: 'array', items: { type: 'string' }, description: 'Only these AI providers may be used: anthropic, openai, xai, perplexity, google, deepseek.' },
    providers_deny: { type: 'array', items: { type: 'string' }, description: 'These AI providers may not be used.' },
    providers_preset: { type: 'string', enum: ['us_developed'], description: 'us_developed: only models built in the US, with a confirmed lineage.' },
    include_providers: { type: 'array', items: { type: 'string', enum: ['deepseek'] }, uniqueItems: true, description: 'Providers that are off by default on the hosted MCP server: "deepseek" adds DeepSeek, which then receives the question. DeepSeek makes no promise not to train on API text and stores data in China.' },
    question: { type: 'string', minLength: 1, maxLength: CROSS_LIMITS.questionChars, description: 'The question to put to the panel, as the user asked it, with any context the models need in the same text. Up to 3 https links in it are read once, server-side, and every model gets the same page text; the result says what was read.' },
  },
  required: ['question'],
  additionalProperties: false,
} as const;

export const CROSS_OUTPUT_SCHEMA = {
  type: 'object',
  properties: {
    synthesized_answer: { type: 'string', description: 'The answer assembled from what the models agreed on, with disagreements kept visible.' },
    consensus_score: { type: 'number', description: '0 to 1: how strongly the responding models converged.' },
    confidence_band: { type: 'string', enum: ['low', 'medium', 'high'] },
    panel: { type: 'object', properties: { responded: { type: 'integer' }, contributed: { type: 'integer' }, total: { type: 'integer' }, missing: { type: 'array', items: { type: 'object', properties: { provider: { type: 'string' }, reason: { type: 'string' } } }, description: 'Models asked that did not answer, and why in plain words.' }, note: { type: ['string', 'null'], description: 'e.g. "5 of 6 models answered. Perplexity didn’t answer: out of credit." Null when all answered.' } } },
    sources: { type: 'array', items: { type: 'object', properties: { url: { type: 'string' }, ok: { type: 'boolean' }, note: { type: 'string' } } }, description: 'The links in the question: "Read from the page: <domain>" or why it could not be read.' },
    divergence: { type: 'array', items: { type: 'object', properties: { claim: { type: 'string' }, note: { type: 'string' } } }, description: 'Where the models disagreed, each as a short statement.' },
    receipt_url: { type: ['string', 'null'], description: 'The public receipt page for this run, with every model’s answer and the consensus analysis.' },
    cost_cents: { type: 'number' },
    disclaimer: { type: 'string' },
  },
  required: ['synthesized_answer', 'consensus_score', 'confidence_band', 'panel', 'divergence', 'receipt_url', 'disclaimer'],
} as const;

export const CROSS_ANNOTATIONS = { title: 'Cross-check a question with six AI models', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

export const CROSS_TOOL = { name: CROSS_TOOL_NAME, title: CROSS_ANNOTATIONS.title, description: CROSS_TOOL_DESCRIPTION, inputSchema: CROSS_INPUT_SCHEMA, outputSchema: CROSS_OUTPUT_SCHEMA, annotations: CROSS_ANNOTATIONS } as const;

export const CROSS_DISCLAIMER = 'A consensus score measures agreement between independent models, not truth in the world. Where a source document exists, check the answer against it with verify_answer.';

export interface CrossCheckResult {
  synthesized_answer: string;
  consensus_score: number;
  confidence_band: 'low' | 'medium' | 'high';
  panel: { responded: number; contributed: number; total: number; missing?: { provider: string; reason: string }[]; note?: string | null };
  /** The links in the question and what was read from each ("Read from the page: kente.build"). */
  sources?: { url: string; ok: boolean; note: string }[];
  divergence: { claim: string; note: string }[];
  receipt_url: string | null;
  cost_cents: number;
}

export type ParsedCross = { ok: true; question: string } | { ok: false; message: string };

export function parseCrossArguments(raw: unknown): ParsedCross {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, message: 'arguments must be an object with "question".' };
  const a = raw as Record<string, unknown>;
  for (const k of Object.keys(a)) if (!['question', 'providers_allow', 'providers_deny', 'providers_preset', 'include_providers'].includes(k)) return { ok: false, message: `unknown argument "${k}"; use question, providers_allow, providers_deny, providers_preset, include_providers.` };
  if (typeof a.question !== 'string' || !a.question.trim()) return { ok: false, message: '"question" must be a non-empty string.' };
  if (a.question.length > CROSS_LIMITS.questionChars) return { ok: false, message: `"question" is longer than ${CROSS_LIMITS.questionChars.toLocaleString('en-US')} characters.` };
  return { ok: true, question: a.question.trim() };
}

/** The text form of a cross-check result, for clients that show only text. */
export function formatCrossResult(r: CrossCheckResult): string {
  const lines = [
    `CONSENSUS ${Math.round(r.consensus_score * 100)}% (${r.confidence_band}): ${r.panel.contributed} of ${r.panel.total} models contributed.`,
    ...(r.panel.note ? [r.panel.note] : []),
    ...(r.sources ?? []).map((s) => s.note),
    r.synthesized_answer,
  ];
  if (r.divergence.length) {
    lines.push('Where the models disagreed:');
    for (const d of r.divergence) lines.push(`- ${d.claim}${d.note ? ` (${d.note})` : ''}`);
  }
  if (r.receipt_url) lines.push(`Receipt: ${r.receipt_url}`);
  lines.push(CROSS_DISCLAIMER);
  return lines.join('\n');
}
