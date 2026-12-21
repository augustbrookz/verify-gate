/**
 * Which rules the code-level checks apply: the released rules ('live') or the rules under
 * evaluation ('next', RULES_VERSION_NEXT). The engine sets the profile around each synchronous
 * call into the rules (withRulesProfile), and the checks read it (rulesNext). Every rules
 * function is synchronous, so a profile set for one call can never leak into a concurrent
 * request: JavaScript cannot interleave another task inside a synchronous call. Outside the
 * engine (direct calls, the code-only benchmark) the profile is 'live'.
 */
export type RulesProfile = 'live' | 'next';

let current: RulesProfile = 'live';

export function rulesNext(): boolean {
  return current === 'next';
}

export function withRulesProfile<T>(profile: RulesProfile, fn: () => T): T {
  if (profile === current) return fn();
  const prev = current;
  current = profile;
  try {
    const out = fn();
    if (out && typeof (out as { then?: unknown }).then === 'function') throw new Error('withRulesProfile takes synchronous functions only');
    return out;
  } finally {
    current = prev;
  }
}
