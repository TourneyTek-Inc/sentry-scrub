import { describe, expect, it } from 'vitest';
import { createScrubber, redactString } from '../index.js';

/**
 * One table of names, tried in both forms (sentry-scrub#15 finding 5).
 * `defaultKeys` (scrubber.ts) matches a name as an object key; the rules
 * (rules.ts) match it inside text. A name added to one and not the other
 * is redacted in one form and sent in the other: add it here first.
 */

const { scrubValue } = createScrubber();

const SECRET = 'S3cr3tValue99';

const names: Record<string, { value?: string; keys: string[] }> = {
  '[redacted]': {
    keys: [
      'token',
      'access_token',
      'accessToken',
      'refresh_token',
      'id_token',
      'secret',
      'client_secret',
      'clientSecret',
      'secret_key',
      'secretKey',
      'secret-key',
      'AWS_SECRET_ACCESS_KEY',
      'secretAccessKey',
      'password',
      'new_password',
      'password_confirmation',
      'passwordConfirm',
      'password1',
      'api_key',
      'apiKey',
      'x-api-key',
      'authorization',
      'Proxy-Authorization',
      'cookie',
      'cookies',
      'set-cookie',
      'signature',
      'stripe-signature',
      'webhookSignature',
      'x-forwarded-for',
      'x_forwarded_for',
      'x-vercel-forwarded-for',
      'x-vercel-proxied-for',
      'x-real-ip',
      'cf-connecting-ip',
      'true-client-ip',
      'clientIp',
      'http.client_ip',
      'client.address',
      'network.peer.address',
      'net.peer.ip',
      'net.sock.peer.addr',
      'ip_address',
      'ipAddress',
      'user.ip_address',
      'remote_addr',
      'remoteAddress',
    ],
  },
  '[redacted] ': { value: 'for=S3cr3tValue99', keys: ['forwarded', 'Forwarded'] },
  '[user:redacted]': { keys: ['uid', 'user_id', 'userId', 'account_id', 'customer_id', 'member_id'] },
  '[code:redacted]': { keys: ['invite_code', 'inviteCode', 'access_code', 'referral_code'] },
};

const cases = Object.entries(names).flatMap(([placeholder, { value = SECRET, keys }]) =>
  keys.map((key) => [key, value, placeholder.trim()] as const),
);

describe('#5 every name is redacted in both forms', () => {
  it.each(cases)('%s', (key, value, placeholder) => {
    expect(scrubValue({ [key]: value }), 'as an object key').toEqual({ [key]: placeholder });

    const json = JSON.stringify({ [key]: value, plan: 'pro' });
    expect(redactString(json), 'inside JSON text').toBe(JSON.stringify({ [key]: placeholder, plan: 'pro' }));

    for (const text of [`${key}=${value}`, `${key}: ${value}`, `${key}=${value}&plan=pro`, `${key}: '${value}'`]) {
      const out = redactString(`before ${text} after`);
      expect(out, text).not.toContain(SECRET);
      expect(out, text).toContain(placeholder);
      expect(out, text).toMatch(/^before .* after$/);
    }

    const link = `/x?${key}=${encodeURIComponent(value)}&plan=pro`;
    const encoded = redactString(`next=${encodeURIComponent(link)}`);
    expect(encoded, 'inside an encoded link').not.toContain(SECRET);
    expect(encoded, 'inside an encoded link').toContain('plan');
  });
});

describe('#5 a header value is redacted to its end', () => {
  it.each([
    ['cookie: sid=abc123xyz; theme=dark; last=x&y', 'cookie=[redacted]'],
    ['cookie: a="x y"; sid=abc123xyz', 'cookie=[redacted]'],
    ['stripe-signature: t=1,v1=deadbeef,v0=cafe', 'stripe-signature=[redacted]'],
    ['x-forwarded-for: 203.0.113.7, unknown, 2001:db8::1', 'x-forwarded-for=[redacted]'],
    ['forwarded: for="[2001:db8::1]:47011";proto=https, for=203.0.113.7', 'forwarded=[redacted]'],
    ['Authorization: Basic dXNlcjpwYXNz', 'Authorization=[redacted]'],
    ['authorization: Digest username="bob", realm="x", response="6629fae4"', 'authorization=[redacted]'],
    ['authorization: SSWS 00abc123xyz', 'authorization=[redacted]'],
  ])('%j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
    expect(redactString(`${input}\nnext: line`)).toBe(`${expected}\nnext: line`);
  });

  it('redacts headers written into a message with JSON.stringify', () => {
    const headers = { cookie: 'sid=abc123xyz; b=2', authorization: 'Bearer abc.def', accept: 'text/html' };
    expect(redactString(`failed ${JSON.stringify(headers)}`)).toBe(
      'failed {"cookie":"[redacted]","authorization":"[redacted]","accept":"text/html"}',
    );
  });

  it('keeps the fields that follow in a query string or a log line', () => {
    expect(redactString('cookie=abc123xyz&plan=pro')).toBe('cookie=[redacted]&plan=pro');
    expect(redactString('client_ip=203.0.113.7 status=500 path=/x')).toBe('client_ip=[redacted] status=500 path=/x');
    expect(redactString('token=abc123xyz, status=500')).toBe('token=[redacted], status=500');
  });
});
