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
      'client.socket.address',
      // A name with more after it is still the name.
      'tokens',
      'refreshTokens',
      'tokenValue',
      'token_hash',
      'session-token.0',
      'passwordHash',
      'secrets',
      'apiKeys',
      'cookieHeader',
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
      // A bare `cookie:` header is redacted to the end of its line.
      expect(out, text).toMatch(/cookie/i.test(key) && text === `${key}: ${value}` ? /^before / : /^before .* after$/);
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
    ['cookie: g_state={"i_l":0,"i_ll":"abc"}; sid=abc123xyz', 'cookie=[redacted]'],
    ['cookie: a=1; flag; sid=abc 123 xyz; t=a:b,c:d', 'cookie=[redacted]'],
    ['set-cookie: sid=abc123xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/', 'set-cookie=[redacted]'],
    ['x-forwarded-for: 203.0.113.7, unknown, 2001:db8::1', 'x-forwarded-for=[redacted]'],
    ['x-forwarded-for: [2001:db8::7334]:4711, 203.0.113.77:99', 'x-forwarded-for=[redacted]'],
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

  it('stops a cookie header at the quote around it', () => {
    expect(redactString(`curl -H 'Cookie: a="x y"; sid=abc123xyz' https://example.com`)).toBe(
      `curl -H 'Cookie=[redacted]' https://example.com`,
    );
    expect(redactString(`{"raw":"cookie: a=1; sid=abc123xyz","plan":"pro"}`)).toBe('{"raw":"cookie=[redacted]","plan":"pro"}');
  });

  it('keeps a count, which is a bare number under a longer name', () => {
    for (const text of ['max_tokens=4096', 'token_count: 5', '{"input_tokens":1200,"passwords":3}', 'tokens%3D12']) {
      expect(redactString(text)).toBe(text);
    }
    expect(redactString('token=123456 password1=123456')).toBe('token=[redacted] password1=[redacted]');
  });

  it('keeps words that only begin like a secret name, and the properties of one', () => {
    for (const text of [
      `"css-tokenizer": "^4.0.0"`,
      'tokenize: fast',
      'secretary: Jane Doe',
      'color={on ? tokens.colors.gold : tokens.colors.muted}',
      `if (token.kind === 'op') return`,
    ]) {
      expect(redactString(text)).toBe(text);
    }
  });

  it('leaves an empty value and reads the key on the next line', () => {
    expect(redactString('Token:\nPassword: abc123xyz')).toBe('Token:\nPassword=[redacted]');
    expect(redactString('Cookie:\r\nX-Api-Key: abc123xyz')).toBe('Cookie:\r\nX-Api-Key=[redacted]');
    expect(redactString('user_id:\n  password: abc123xyz')).toBe('user_id:\n  password=[redacted]');
    expect(redactString('secret:\n  "password": "abc123xyz"')).toBe('secret:\n  "password": "[redacted]"');
    expect(redactString('token=\npassword=abc123xyz')).toBe('token=\npassword=[redacted]');
    // The value itself may be on the next line, base64 padding and all.
    expect(redactString('password:\n  YWJjMTIz==\nnext')).toBe('password=[redacted]\nnext');
  });

  it('keeps the fields that follow in a query string or a log line', () => {
    expect(redactString('cookie=abc123xyz&plan=pro')).toBe('cookie=[redacted]&plan=pro');
    expect(redactString('client_ip=203.0.113.7 status=500 path=/x')).toBe('client_ip=[redacted] status=500 path=/x');
    expect(redactString('token=abc123xyz, status=500')).toBe('token=[redacted], status=500');
  });
});
