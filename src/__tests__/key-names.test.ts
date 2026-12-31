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
      'token.value',
      'tokens.primary',
      'tokenIssued',
      'secretIsolationKey',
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
    ['x-forwarded-for: 1.2.3.4, [203.0.113.77]:80', 'x-forwarded-for=[redacted]'],
    ["x-forwarded-for: [::1, '203.0.113.77']", 'x-forwarded-for=[redacted]'],
    ['clientIp: [2001:db8::1 203.0.113.77]', 'clientIp=[redacted]'],
    ['signature: [12:30:45, abc123xyz]', 'signature=[redacted]'],
    // The next field is not one more address.
    ['client_ip=[::1]:5000, session_token=abc123xyz', 'client_ip=[redacted], session_token=[redacted]'],
    ['x-forwarded-for: [::1], tokens=[abc123xyz, def456uvw]', 'x-forwarded-for=[redacted], tokens=[redacted]'],
    ['client_ip=1.1.1.1, plan=pro', 'client_ip=[redacted], plan=pro'],
    // A cookie header may quote a value, start with one, or run on to the next line.
    ['set-cookie: id="abc", session=abc123xyz; Path=/', 'set-cookie=[redacted]'],
    ['cookie: a="x" ; session=abc123xyz', 'cookie=[redacted]'],
    ['cookie: a=1;\r\n session=abc123xyz', 'cookie=[redacted]'],
    ['cookie: prefs={"a":"b", "c":1}; session=abc123xyz', 'cookie=[redacted]'],
    ['cookie: "a=1"; session=abc123xyz', 'cookie: "[redacted]'],
    ['cookie: {"a":1}; session=abc123xyz', 'cookie=[redacted]'],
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

  it('keeps the rest of a sentence about a cookie', () => {
    expect(redactString('Failed to set cookie: domain mismatch for route /api/login status=400')).toBe(
      'Failed to set cookie=[redacted] mismatch for route /api/login status=400',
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
    for (const text of ['token=123456', 'password1=123456', 'password_new=12345678', 'passwordRepeat=24681357', 'token_code=123456']) {
      expect(redactString(text), text).toMatch(/=\[redacted\]$/);
    }
  });

  it('keeps words that only begin like a secret name, and the properties of one', () => {
    for (const text of [
      `"css-tokenizer": "^4.0.0"`,
      'tokenize: fast',
      'secretary: Jane Doe',
      'color={on ? tokens.colors.gold : tokens.colors.muted}',
      `if (token.kind === 'op') return`,
      'TokenExpiredError: jwt expired',
      'JsonWebTokenError: invalid signature',
      'AuthorizationError: not allowed',
      'http://token-service:3000/v1/users failed 502',
      'http://cookie-service:8080/v1/users failed 502',
      'not authorized to perform: secretsmanager:GetSecretValue on resource',
      'passwordless: yes',
      'at parse (/app/cookie-parser.js:12:34)',
      'at tokenHelper:12:5',
    ]) {
      expect(redactString(text)).toBe(text);
    }
  });

  it('redacts both of two fields, however they are laid out', () => {
    const both = [
      // Lines inside stringified JSON: the line break is a backslash and a letter.
      String.raw`{"msg":"X-Forwarded-For: 1.2.3.4\r\nX-Api-Key: S3CRET\r\nHost: x"}`,
      String.raw`{"msg":"Authorization: Basic abc=\r\nX-Api-Key: S3CRET"}`,
      String.raw`{"msg":"Authorization: Bearer abcdef\r\nX-Api-Key: S3CRET"}`,
      String.raw`{"msg":"token_type: bearer\naccess_token: S3CRET"}`,
      String.raw`{"msg":"password: abc\ntoken: S3CRET"}`,
      String.raw`{"msg":"password: abc\ntoken:S3CRET"}`,
      String.raw`{"msg":"password=abc\ntoken=S3CRET"}`,
      String.raw`{"msg":"password = abc\ntoken = S3CRET"}`,
      String.raw`{"msg":"client_ip=1.2.3.4\nauthorization=Bearer S3CRET"}`,
      String.raw`{"msg":"password=abc\ntoken=\"S3CRET S3CRET\""}`,
      // Not a line break: a Windows domain and a user named nick.
      String.raw`password: CORP\nick:S3CRET`,
      String.raw`{"msg":"x-forwarded-for: 1.2.3.4\nx-real-ip: 203.0.113.77"}`,
      // A Java map.
      '{Cookie=a=1; b=2, Authorization=Bearer S3CRET}',
      '{Cookie=a=1; b=2, Accept=*/*, Authorization=Basic S3CRET==}',
      '{x-forwarded-for=1.2.3.4, Authorization=Bearer S3CRET}',
      '{x-signature=abc, Accept=*/*, Authorization=Bearer S3CRET}',
      // An empty field, then one of ours.
      'X-Real-IP: \nX-User-Id: S3CRET99',
      'Cookie:\ninvite_code: S3CRET',
      'x-real-ip= Authorization="Bearer S3CRET"',
      'cookie = \npassword = S3CRET',
      'client_ip = \nclient_secret = S3CRET',
      // A config file.
      'signature = abc\napi_key = S3CRET',
      'cookie_name = sid\naccess_token = S3CRET',
      'authorization = abc\nuser_id = S3CRET99',
      // A log line of `name=value`, its values bare.
      'signature=abc Authorization=Bearer S3CRET',
      'cookieName=sid authorization=Bearer S3CRET',
      'cookie= Authorization=Bearer S3CRET',
      'token= Authorization="Bearer S3CRET"',
      'map[cookie: Authorization:Bearer S3CRET]',
      'uid= access_token=S3CRET',
      'cookie:\nAuthorization:Bearer S3CRET',
      'cookie= Authorization="Bearer S3CRET"',
      'token:  Authorization: Bearer S3CRET',
      // One item of a cookie already redacted, or empty: the rest still is not ours to skip.
      'cookie: token=[redacted]; sid=S3CRET',
      'cookie: token= ; sid=S3CRET',
      String.raw`{"log":"cookie: \ntoken: S3CRET"}`,
      String.raw`{"log":"token: \r\naccess_token: S3CRET"}`,
      // Addresses with only a space, or nothing, between them.
      'x-forwarded-for: 203.0.113.77 203.0.113.78',
      'x-forwarded-for: , 203.0.113.77',
    ];
    for (const text of both) {
      const once = redactString(text);
      expect(once, text).not.toMatch(/S3CRET|203\.0/);
      expect(redactString(once), `${text}, swept twice`).toBe(once);
    }
    expect(redactString(both[0]!)).toBe(String.raw`{"msg":"X-Forwarded-For=[redacted]\r\nX-Api-Key=[redacted]\r\nHost: x"}`);
    expect(redactString(String.raw`password=abc\new`)).toBe('password=[redacted]');
    expect(redactString('Authorization: secret_abc:S3CRET')).toBe('Authorization=[redacted]');
    expect(redactString('Authorization: OAuth oauth_token="a", oauth_nonce="b", oauth_verifier="S3CRET"')).toBe('Authorization=[redacted]');
  });

  it('does not take the next key for a header', () => {
    expect(redactString('Invalid signature: token: abc123xyz')).toBe('Invalid signature: token=[redacted]');
    expect(redactString('signature: "password":"abc123xyz"')).toBe('signature: "password":"[redacted]"');
    expect(redactString('signature: "token: abc123xyz def"')).toBe('signature: "[redacted]"');
  });

  it('does not take the key after `bearer` for a token', () => {
    expect(redactString('token_type=bearer refresh_token=abc123xyz')).toBe('token_type=[redacted] refresh_token=[redacted]');
    expect(redactString('token_type: bearer\npassword: abc123xyz')).toBe('token_type=[redacted]\npassword=[redacted]');
    expect(redactString('token_type=bearer "password":"abc123xyz"')).toBe('token_type=[redacted] "password":"[redacted]"');
    expect(redactString('authorization: Basic\nX-Api-Key: abc123xyz')).toBe('authorization=[redacted]\nX-Api-Key=[redacted]');
    // Anything else after it is the token.
    for (const text of ['token: Bearer abc123xyz', 'authorization: Bearer sid=abc123xyz', 'authorization: Bearer me:abc123xyz']) {
      expect(redactString(text), text).toMatch(/^\w+=\[redacted\]$/);
    }
  });

  it('leaves an empty value and reads the key on the next line', () => {
    expect(redactString('Token:\nPassword: abc123xyz')).toBe('Token:\nPassword=[redacted]');
    expect(redactString('Cookie:\r\nX-Api-Key: abc123xyz')).toBe('Cookie:\r\nX-Api-Key=[redacted]');
    expect(redactString('user_id:\n  password: abc123xyz')).toBe('user_id:\n  password=[redacted]');
    expect(redactString('secret:\n  "password": "abc123xyz"')).toBe('secret:\n  "password": "[redacted]"');
    expect(redactString('token=\npassword=abc123xyz')).toBe('token=\npassword=[redacted]');
    expect(redactString('API_KEY=\nDB_PASSWORD= abc123xyz')).toBe('API_KEY=\nDB_PASSWORD=[redacted]');
    expect(redactString('user_id:\ninvite_code: ABC123')).toBe('user_id:\ninvite_code=[code:redacted]');
    // A next line that is no key of ours is the value, whatever it looks like.
    for (const text of [
      'Cookie:\n  session=abc123xyz',
      'Stripe-Signature:\n  t=1700000000,v1=abc123xyz',
      "{ headers:\n   { cookie:\n      'session=abc123xyz; theme=dark' } }",
      "password:\n   'plan: abc123xyz'",
      'password:\nabc123xyz: rejected',
      'API_KEY=\nDB_PASS=abc123xyz',
      'Cookie:\n  auth_token=q; session=abc123xyz',
    ]) {
      expect(redactString(text), text).not.toContain('abc123xyz');
    }
    // The value itself may be on the next line, base64 padding and all.
    expect(redactString('password:\n  YWJjMTIz==\nnext')).toBe('password=[redacted]\nnext');
  });

  it('keeps the fields that follow in a query string or a log line', () => {
    expect(redactString('cookie=abc123xyz&plan=pro')).toBe('cookie=[redacted]&plan=pro');
    expect(redactString('client_ip=203.0.113.7 status=500 path=/x')).toBe('client_ip=[redacted] status=500 path=/x');
    expect(redactString('token=abc123xyz, status=500')).toBe('token=[redacted], status=500');
  });
});
