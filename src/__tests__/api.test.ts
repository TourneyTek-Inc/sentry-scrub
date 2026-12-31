import { describe, expect, it } from 'vitest';
import * as api from '../index.js';
import { buildSweepRegex, createScrubber, defaultRules, keyValueRule } from '../index.js';

/**
 * The public surface consumers build on. Poker Hawk composes its scrubber
 * from `defaultRules.find((r) => r.name === …)!` and `keyValueRule`, so a
 * renamed rule or option makes `find(...)!` undefined and breaks every
 * app's Sentry at import time. Changing anything pinned here is a major
 * version.
 */
describe('public API', () => {
  it('exports exactly these values', () => {
    expect(Object.keys(api).sort()).toEqual([
      'buildSweepRegex',
      'createScrubber',
      'defaultKeys',
      'defaultRules',
      'keyValueRule',
      'redactString',
      'scrubSentryEvent',
      'scrubSentrySpan',
    ]);
  });

  it('keeps the default rule names, in order', () => {
    expect(defaultRules.map((r) => r.name)).toEqual([
      'secretKeyValue',
      'identifierKeyValue',
      'codeKeyValue',
      'email',
      'jwt',
      'bearerToken',
      'providerKey',
      'connectionPassword',
    ]);
  });

  it('builds the scrubber Poker Hawk builds, with every rule it looks up present', () => {
    const named = (name: string) => defaultRules.find((r) => r.name === name);
    for (const name of ['secretKeyValue', 'email', 'jwt', 'bearerToken', 'providerKey']) {
      expect(named(name), name).toBeDefined();
    }
    const scrubber = createScrubber({
      keys: {
        identifier: /(?:\buid\b|user[_-]?id|member[_-]?id|player[_-]?id|host[_-]?uid)/i,
        code: /(?:invite|join[_-]?code|invite[_-]?code|tournament[_-]?code)/i,
      },
      rules: [
        named('secretKeyValue')!,
        keyValueRule({
          name: 'identifierKeyValue',
          keys: ['uid', 'user_id', 'member_id', 'player_id', 'host_uid'],
          placeholder: '[user:redacted]',
          minValueLength: 8,
        }),
        keyValueRule({
          name: 'codeKeyValue',
          keys: ['invite_code', 'join_code', 'tournament_code'],
          placeholder: '[code:redacted]',
          minValueLength: 4,
        }),
        ...defaultRules.filter((r) => ['email', 'jwt', 'bearerToken', 'providerKey'].includes(r.name)),
      ],
    });
    expect(scrubber.redactString('host_uid: abc123def456 join_code=9F2K for a@b.com')).toBe(
      'host_uid=[user:redacted] join_code=[code:redacted] for [email:redacted]',
    );
  });

  it("keeps keyValueRule's options: name, keys, placeholder, minValueLength, valueChars", () => {
    const rule = keyValueRule({
      name: 'ticket',
      keys: ['ticket_id'],
      placeholder: '[ticket:redacted]',
      minValueLength: 3,
      valueChars: '[A-Z0-9]',
    });
    expect(rule.name).toBe('ticket');
    const scrubber = createScrubber({ rules: [rule] });
    expect(scrubber.redactString('ticket_id=AB1 and ticket_id=A1')).toBe('ticket_id=[ticket:redacted] and ticket_id=A1');
  });
});

describe('buildSweepRegex', () => {
  it('forces the g and i flags onto every rule', () => {
    const re = buildSweepRegex([{ name: 'shout', pattern: 'abc', replace: () => 'x' }]);
    expect(re.flags).toBe('gi');
    expect('ABC abc'.replace(re, 'x')).toBe('x x');
  });

  it('throws at construction on an invalid or duplicate rule name', () => {
    const rule = (name: string) => ({ name, pattern: 'a', replace: () => '' });
    expect(() => buildSweepRegex([rule('bad-name')])).toThrow(/Invalid sweep rule name/);
    expect(() => buildSweepRegex([rule('a1'), rule('a1')])).toThrow(/Duplicate sweep rule name/);
  });
});
