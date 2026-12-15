import { describe, expect, it } from 'vitest';
import { createScrubber, defaultRules, keyValueRule, redactString, scrubSentryEvent } from '../index.js';

/**
 * Leaks found by the November 2026 review (sentry-scrub#9). Each `it`
 * names its finding, and each fails on 84c05ad (1.0.0).
 */

/** A scrubber with the identifier and code rules a consumer adds, as Poker Hawk does. */
const withConsumerRules = createScrubber({
  rules: [
    defaultRules.find((r) => r.name === 'secretKeyValue')!,
    keyValueRule({
      name: 'identifierKeyValue',
      keys: ['uid', 'user_id', 'player_id', 'host_uid'],
      placeholder: '[user:redacted]',
      minValueLength: 8,
    }),
    keyValueRule({
      name: 'codeKeyValue',
      keys: ['invite_code', 'join_code'],
      placeholder: '[code:redacted]',
      minValueLength: 4,
    }),
    ...defaultRules.filter((r) => ['email', 'jwt', 'bearerToken', 'providerKey'].includes(r.name)),
  ],
});

describe('#1 a key with a prefix is still a key', () => {
  it.each([
    ['refresh failed: refresh_token=abc123xyz', 'refresh failed: refresh_token=[redacted]'],
    ['client_secret=abc123xyz&grant_type=x', 'client_secret=[redacted]&grant_type=x'],
    ['new_password=hunter2', 'new_password=[redacted]'],
    ['id_token=abc123xyz', 'id_token=[redacted]'],
    ['x_api_key: abc123xyz', 'x_api_key=[redacted]'],
    ['refreshToken=abc123xyz', 'refreshToken=[redacted]'],
    ['clientSecret: abc123xyz', 'clientSecret=[redacted]'],
  ])('redacts %j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
  });

  it('redacts a prefixed identifier key', () => {
    expect(redactString('lookup firebase_uid=FIREBASEUID12345 failed')).toBe(
      'lookup firebase_uid=[user:redacted] failed',
    );
    expect(withConsumerRules.redactString('club_player_id: PLAYER123456')).toBe(
      'club_player_id=[user:redacted]',
    );
    expect(withConsumerRules.redactString('old_join_code=AB12CD')).toBe('old_join_code=[code:redacted]');
  });

  it('does not turn an ordinary word into a key', () => {
    for (const benign of ['fluid=12345678910', 'token_count=5', 'max_tokens=4096', 'passwords=3']) {
      expect(redactString(benign), benign).toBe(benign);
    }
  });
});

describe('#2 quoted keys and values, as JSON.stringify and util.inspect write them', () => {
  it('redacts stringified JSON and keeps it valid', () => {
    const out = redactString(JSON.stringify({ password: 'hunter 2', token: 'abc', plan: 'pro' }));
    expect(out).toBe('{"password":"[redacted]","token":"[redacted]","plan":"pro"}');
    expect(JSON.parse(out)).toEqual({ password: '[redacted]', token: '[redacted]', plan: 'pro' });
  });

  it('redacts JSON with spaces around the colon', () => {
    expect(redactString('{"password" : "hunter2"}')).toBe('{"password" : "[redacted]"}');
  });

  it('redacts the util.inspect form', () => {
    expect(redactString("{ password: 'hunter2', user: 'x' }")).toBe("{ password: '[redacted]', user: 'x' }");
  });

  it('redacts JSON stringified twice (JSON inside a JSON string)', () => {
    const twice = JSON.stringify(JSON.stringify({ password: 'hunter2' }));
    const out = redactString(twice);
    expect(out).not.toContain('hunter2');
    expect(JSON.parse(JSON.parse(out))).toEqual({ password: '[redacted]' });
  });

  it('redacts a quoted value after a bare key', () => {
    expect(redactString('password="hunter 2" rejected')).toBe('password="[redacted]" rejected');
  });

  it('redacts a quoted Bearer header value whole', () => {
    expect(redactString('{"authorization":"Bearer abc123.def-456"}')).toBe('{"authorization":"[redacted]"}');
  });

  it('redacts quoted identifiers and codes', () => {
    expect(redactString('{"uid":"FIREBASEUID12345"}')).toBe('{"uid":"[user:redacted]"}');
    expect(withConsumerRules.redactString("{ host_uid: 'abc123def456' }")).toBe("{ host_uid: '[user:redacted]' }");
    expect(withConsumerRules.redactString('{"join_code":"AB12"}')).toBe('{"join_code":"[code:redacted]"}');
  });

  it('leaves unquoted true, false, null and undefined alone', () => {
    const flags = '{"refresh_token":null,"is_secret":true,"password":false} token=undefined';
    expect(redactString(flags)).toBe(flags);
  });

  it('keeps the 1.0 output for the unquoted form', () => {
    expect(redactString('password: hunter2')).toBe('password=[redacted]');
    expect(withConsumerRules.redactString('host_uid: abc123def456')).toBe('host_uid=[user:redacted]');
  });
});

describe('#4 a percent-encoded @ is still an email', () => {
  it('redacts %40 in free text', () => {
    expect(redactString('GET /reset?email=someone%40example.com&step=2')).toBe(
      'GET /reset?email=[email:redacted]&step=2',
    );
  });

  it('redacts %40 in request.url, breadcrumb data.url and the string query_string', () => {
    const event = scrubSentryEvent({
      request: {
        url: 'https://app.example/reset?email=someone%40example.com',
        query_string: 'email=someone%40example.com',
      },
      breadcrumbs: [{ data: { url: '/unsubscribe?e=someone%40example.com' } }],
    });
    expect(event.request?.url).toBe('https://app.example/reset?email=[email:redacted]');
    expect(event.request?.query_string).toBe('email=[email:redacted]');
    expect(event.breadcrumbs?.[0]?.data).toEqual({ url: '/unsubscribe?e=[email:redacted]' });
  });
});
