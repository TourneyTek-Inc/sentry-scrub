import { describe, expect, it } from 'vitest';
import { createScrubber, defaultRules, keyValueRule, redactString } from '../index.js';

/**
 * #9 finding 5: the sweep regex must run in linear time. Each input is
 * 40,000 characters shaped to make a backtracking rule rescan the rest
 * of the string from every start position. On 84c05ad `a.` took about
 * 0.8 s and the JWT shape about 0.4 s; linear, each takes a few ms.
 *
 *
 * The budget is generous on purpose (CI runners are slower than a
 * laptop): it is there to catch quadratic growth, not to benchmark.
 */
const N = 40_000;
const BUDGET_MS = 200;

const repeat = (unit: string) => unit.repeat(Math.ceil(N / unit.length)).slice(0, N);

/**
 * Each shape is aimed at a rule that exists today. A new rule needs its
 * own: repeat the characters that rule repeats, and stop just short of a
 * match. Without one, a slow rule passes this file.
 */
const adversarial: Record<string, string> = {
  'provider keys, one short': repeat('sk-proj-abc ghp_abc xoxb-abc AKIAABC '),
  'an OpenAI key of dashes': 'sk-proj-' + repeat('-'),
  'OpenAI prefixes in a run': repeat('sk-proj-'),
  'a GitHub token that never ends': repeat('ghp_abc_'),
  'Slack prefixes in a run of dashes': repeat('xoxb-----'),
  'a Slack token of dashes': 'xoxb-' + repeat('-'),
  'AWS prefixes in a run': repeat('AKIA'),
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

  // sentry-scrub#15: the shapes 1.2.0 added, each on its own worst case.
  'encoded pairs': repeat('token%3D'),
  'pairs encoded three times': repeat('token%25253D'),
  'encoded quotes that never close': repeat('token%3A%22a'),
  'encoded escapes': 'token%3D%22' + repeat('a%5C%22'),
  'encoded percent signs': repeat('%25'),
  'encoded brackets': repeat('token%3D%5B'),
  'an encoded @': repeat('a%2540'),
  'brackets after a key': repeat('token[]'),
  'encoded brackets after a key': repeat('token%5B%5D'),
  'lists that never close': repeat('{"token":["a",'),
  'a list with more items than are followed': 'token=[' + repeat('"a",'),
  'nested brackets that never close': 'token=' + repeat('[{'),
  'closing brackets after a value': 'token=a' + repeat(']}'),
  'strings escaped twice': repeat('token:\\\\\\"a'),
  'backslashes in a string': 'token="' + repeat('\\'),
  'equals signs after a key': 'token' + repeat('='),
  'cookie pairs': 'cookie: ' + repeat('a=1; '),
  'cookie headers': repeat('cookie: a="'),
  'forwarded addresses': 'x-forwarded-for: ' + repeat('1.1.1.1, '),
  'the word forwarded': repeat('forwarded: a'),
  'authorization schemes': repeat('authorization: Abc '),
  'secret key names': repeat('secret access '),
  'schemes': repeat('a-a+://'),
  'connection addresses without an @': repeat('a://b:c'),
  'encoded connection addresses': repeat('a%3A%2F%2Fb%3A'),
  'connection addresses full of @': repeat('a://b:c@@@@'),
  'long key names': repeat('token.a.b'),
  'counts under a longer name': repeat('tokens=1 '),
  'a count that never ends': 'tokens=' + repeat('1'),
  'names inside brackets': repeat('token[a'),
  'encoded names inside brackets': repeat('token%5Ba'),
  'empty keys on their own lines': repeat('token:\n'),
  'a key and blank lines': 'token:' + repeat('\n'),
  'a key on every next line': repeat('token:\n a '),
  'a cookie header of quotes': 'cookie: ' + repeat('"]'),
  'a cookie header of spaces': 'cookie: a' + repeat(' '),
  'a cookie header with nothing in it': 'cookie: ' + repeat(' '),
  'cookie header names': repeat('cookie: '),
  'addresses in brackets': 'x-forwarded-for: ' + repeat('[2001:db8::1]:47, '),
  'an address that never closes': repeat('client ip: [::'),
  'a cookie header of quoted values': 'cookie: ' + repeat('="'),
  'a cookie header of open braces': repeat('cookie: {'),
  'a cookie header that runs on': 'cookie: a=1' + repeat(';\n a='),
  'keys on every next line, never closed': repeat('token:\nx-'),
  'dotted key names': repeat('token.a.b.c.d'),
  'error names': repeat('tokenerr'),
  'bearer after bearer': 'token: ' + repeat('bearer '),
  'a connection path of @': repeat('a://b:c/@'),
  'escaped line breaks in a value': 'token: a' + repeat('\\n'),
  'escaped line breaks before a value': 'token: ' + repeat('\\n'),
  'keys after escaped line breaks': repeat('token: a\\nb'),
  'backslashes before a key': repeat('token:\\\\\\'),
  'empty addresses': repeat('client ip: x-'),
  'addresses with spaces between': 'client ip: ' + repeat('1.1.1.1 '),
  'placeholders after a cookie': 'cookie: ' + repeat('a=[redacted]; '),
  'strings with doubled backslashes': 'token="' + repeat('\\\\"'),
  'doubled backslashes and spaces': 'token="' + repeat('\\\\"        '),
  'strings escaped seven deep': repeat('token:\\\\\\\\\\\\\\"a'),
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

describe('the sweep is quick to compile', () => {
  // A key's lookahead repeated in each form of value made the first call
  // take a second in Node. It takes about 10 ms; an app waits for it once.
  it('answers its first call within budget', () => {
    const start = Date.now();
    createScrubber().redactString('first call');
    createScrubber({ rules: [...defaultRules, keyValueRule({ name: 'first', keys: ['first'], placeholder: '[x]' })] }).redactString('a');
    expect(Date.now() - start).toBeLessThan(BUDGET_MS);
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
