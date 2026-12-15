import { describe, expect, it } from 'vitest';
import { createScrubber, defaultRules, keyValueRule, redactString } from '../index.js';

/**
 * #9 finding 5: the sweep regex must run in linear time. Each input is
 * 40,000 characters shaped to make a backtracking rule rescan the rest
 * of the string from every start position. On 84c05ad `a.` took about
 * 0.8 s and the JWT shape about 0.4 s; linear, each takes a few ms.
 *
 * The budget is generous on purpose (CI runners are slower than a
 * laptop): it is there to catch quadratic growth, not to benchmark.
 */
const N = 40_000;
const BUDGET_MS = 200;

const repeat = (unit: string) => unit.repeat(Math.ceil(N / unit.length)).slice(0, N);

const adversarial: Record<string, string> = {
  'a.': repeat('a.'),
  'word characters': repeat('a'),
  'a-a-': repeat('a-'),
  'a_a_': repeat('a_'),
  'a dashed run ending in a key': repeat('a-').slice(0, N - 5) + 'token',
  'key noise': repeat('token= '),
  'quote noise': repeat('"password":"x'),
  'escaped quote noise': repeat('\\"token\\":\\"ab'),
  'single quote noise': repeat("password: 'x"),
  'prefix noise': repeat('x_uid_'),
  'whitespace after a key': 'token' + ' '.repeat(N),
  'jwt-like run': repeat('eyJaaaaaa-'),
  'jwt with one dot': 'eyJaaaaaa.' + repeat('eyJa-'),
  'a@': repeat('a@'),
  '%40': repeat('a%40'),
  'long dotted domains': repeat('a@' + 'aa1.'.repeat(80) + ' '),
  'Bearer noise': repeat('Bearer -'),
  'provider key noise': repeat('-sk_aaaaaaa'),
};

/** Best of three, so one slow tick on a shared runner does not fail the build. */
function bestOf3(fn: () => void): number {
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const start = Date.now();
    fn();
    best = Math.min(best, Date.now() - start);
  }
  return best;
}

const consumer = createScrubber({
  rules: [
    ...defaultRules,
    keyValueRule({ name: 'playerKeyValue', keys: ['player_id', 'host_uid'], placeholder: '[user:redacted]' }),
  ],
});

describe('#5 the sweep runs in linear time', () => {
  it.each(Object.entries(adversarial))('sweeps 40k characters of %s within budget', (_name, input) => {
    expect(input.length).toBeGreaterThanOrEqual(N);
    const ms = bestOf3(() => redactString(input));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('stays linear with consumer key=value rules added', () => {
    for (const [name, input] of Object.entries(adversarial)) {
      const ms = bestOf3(() => consumer.redactString(input));
      expect(ms, name).toBeLessThan(BUDGET_MS);
    }
  });
});

describe('#5 bounding the rules still redacts real values', () => {
  it('redacts an email with a 64-character local part', () => {
    expect(redactString(`to ${'a'.repeat(64)}@example.com now`)).toBe('to [email:redacted] now');
  });

  it('redacts a JWT after a quote, a slash, an equals sign or a newline', () => {
    const jwt = ['eyJhbGciOi', 'eyJzdWIiOjEyMw', 'SflKxwRJSMeKKF2QT4'].join('.');
    expect(redactString(`"${jwt}"`)).toBe('"[token:redacted]"');
    expect(redactString(`/verify/${jwt}`)).toBe('/verify/[token:redacted]');
    expect(redactString(`t=${jwt}`)).toBe('t=[token:redacted]');
    expect(redactString(`line\n${jwt}`)).toBe('line\n[token:redacted]');
  });

  it('redacts a JWT whose header is long (an x5c certificate chain)', () => {
    const jwt = ['eyJ' + 'A'.repeat(3000), 'eyJzdWIiOjEyMw', 'SflKxwRJSMeKKF2QT4'].join('.');
    expect(redactString(`signedPayload ${jwt} end`)).toBe('signedPayload [token:redacted] end');
  });

  it('still redacts before it truncates', () => {
    const jwt = ['eyJhbGciOiJIUzI1', 'eyJzdWIiOjEyMzQ1Njc4', 'SflKxwRJSMeKKF2QT4fwpMeJ'].join('.');
    const out = redactString(`${'x'.repeat(1980)} ${jwt}`);
    expect(out).not.toContain('eyJhbGci');
    expect(out).toContain('[token:redacted]');
  });
});
