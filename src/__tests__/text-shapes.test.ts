import { describe, expect, it } from 'vitest';
import { createScrubber, defaultRules, keyValueRule, redactString } from '../index.js';

/**
 * Text shapes the sweep did not know before 1.2.0 (sentry-scrub#15
 * findings 3, 6 and 7). Each `redacts` case fails on 649e0bc (1.1.0).
 *
 * `hunter2`, `abc123xyz` and friends stand for the secret: every case
 * asserts the exact output, so a leaked tail cannot hide behind a
 * `[redacted]` that looks right.
 */

const FAKE_JWT = ['eyJhbGciOi', 'eyJzdWIiOjEyMw', 'SflKxwRJSMeKKF2QT4'].join('.');
const FAKE_STRIPE_KEY = ['sk', 'live', '51HxYzAbCdEf'].join('_');

const encode = (text: string, times = 1): string => (times === 0 ? text : encode(encodeURIComponent(text), times - 1));

describe('#3 a secret inside an encoded link or encoded JSON', () => {
  it.each([
    ['next=%2Freset%3Ftoken%3Dabc123xyz', 'next=%2Freset%3Ftoken%3D[redacted]'],
    ['next=%2Freset%3Ftoken%3Dabc123xyz&page=2', 'next=%2Freset%3Ftoken%3D[redacted]&page=2'],
    ['next=%2Freset%3Ftoken%3Dabc123xyz%26step%3D2', 'next=%2Freset%3Ftoken%3D[redacted]%26step%3D2'],
    ['next=%2freset%3ftoken%3dabc123xyz%26step%3d2', 'next=%2freset%3ftoken%3d[redacted]%26step%3d2'],
    ['input=%7B%22password%22%3A%22hunter2%22%7D', 'input=%7B%22password%22%3A%22[redacted]%22%7D'],
    ['input=%7B%22password%22%3A%22hunter%202%22%2C%22plan%22%3A%22pro%22%7D', 'input=%7B%22password%22%3A%22[redacted]%22%2C%22plan%22%3A%22pro%22%7D'],
    ['input=%7B%22pin_token%22%3A123456%7D', 'input=%7B%22pin_token%22%3A[redacted]%7D'],
    ['user[password]=hunter2', 'user[password]=[redacted]'],
    ['user%5Bpassword%5D=hunter2&x=1', 'user%5Bpassword%5D=[redacted]&x=1'],
    ['user[password][]=hunter2&x=1', 'user[password][]=[redacted]&x=1'],
    ['token[value]=hunter2&x=1', 'token[value]=[redacted]&x=1'],
    ["headers['authorization'] = 'Bearer abc.def'", "headers['authorization'] = '[redacted]'"],
    ['to someone%2540example.com now', 'to [email:redacted] now'],
    ['x=%25253Fuser%2525255Btoken%2525255D%25253Dabc123xyz', 'x=%25253Fuser%2525255Btoken%2525255D%25253D[redacted]'],
  ])('redacts %j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
  });

  it.each([1, 2, 3])('redacts a reset link encoded %i times', (times) => {
    const out = redactString(`GET /login?next=${encode('/reset?token=abc123xyz&step=2', times)} 500`);
    expect(out).toBe(`GET /login?next=${encode('/reset?token=', times)}[redacted]${encode('&step=2', times)} 500`);
  });

  it.each([1, 2, 3])('redacts JSON encoded %i times', (times) => {
    const out = redactString(`q=${encode('{"password":"hunter 2","plan":"pro"}', times)}`);
    expect(out).toBe(`q=${encode('{"password":"', times)}[redacted]${encode('","plan":"pro"}', times)}`);
  });

  it('redacts what encodeURI leaves half encoded', () => {
    expect(redactString(encodeURI('/x?q={"password":"hun&ter2"}'))).toBe('/x?q=%7B%22password%22:%22[redacted]%22%7D');
  });

  it('keeps an encoded & that belongs to a value written plainly', () => {
    // `password=hunter%262` is the password `hunter&2`: stopping at the
    // `%26` would send the rest of it.
    expect(redactString('password=hunter%262&x=1')).toBe('password=[redacted]&x=1');
    expect(redactString('next=%3Ftoken%3Dabc%2526def%26x%3D1')).toBe('next=%3Ftoken%3D[redacted]%26x%3D1');
  });

  it('redacts identifiers, codes, JWTs, bearer tokens and provider keys that follow an encoded separator', () => {
    expect(redactString('next=%2Fu%3Fuid%3DFIREBASEUID12345%26x%3D1')).toBe('next=%2Fu%3Fuid%3D[user:redacted]%26x%3D1');
    expect(redactString('next=%2Fjoin%3Finvite_code%3DAB12CD')).toBe('next=%2Fjoin%3Finvite_code%3D[code:redacted]');
    expect(redactString(`next=%2Fverify%3Ft%3D${FAKE_JWT}`)).toBe('next=%2Fverify%3Ft%3D[token:redacted]');
    expect(redactString(`next=%2Fpay%3Fk%3D${FAKE_STRIPE_KEY}`)).toBe('next=%2Fpay%3Fk%3D[key:redacted]');
    expect(redactString('h=Bearer%20abc123.def%2F456&x=1')).toBe('h=Bearer [token:redacted]&x=1');
  });

  it('gives consumer rules the same shapes', () => {
    const scrubber = createScrubber({
      rules: [...defaultRules, keyValueRule({ name: 'player', keys: ['player_id'], placeholder: '[user:redacted]' })],
    });
    expect(scrubber.redactString('next=%2Fp%3Fplayer_id%3DPLAYER123456')).toBe('next=%2Fp%3Fplayer_id%3D[user:redacted]');
    expect(scrubber.redactString('filter[player_id]=PLAYER123456')).toBe('filter[player_id]=[user:redacted]');
    expect(scrubber.redactString('%7B%22player_id%22%3A%22PLAYER123456%22%7D')).toBe(
      '%7B%22player_id%22%3A%22[user:redacted]%22%7D',
    );
  });
});

describe('#6 a secret key that holds a list or an object', () => {
  it.each([
    ['{"token":["abc123xyz"]}', '{"token":[redacted]}'],
    ['{"token":["abc123xyz","def456"],"plan":"pro"}', '{"token":[redacted],"plan":"pro"}'],
    ['{"secret":{"value":"abc123xyz","n":[1,{"a":"b"}]},"plan":"pro"}', '{"secret":[redacted],"plan":"pro"}'],
    ['{"token":["a]bc","d}ef"],"plan":"pro"}', '{"token":[redacted],"plan":"pro"}'],
    ["{ authorization: [ 'Basic abc123xyz' ], plan: 'pro' }", "{ authorization=[redacted], plan: 'pro' }"],
    ['{\\"token\\":[\\"abc123xyz\\"],\\"plan\\":\\"pro\\"}', '{\\"token\\":[redacted],\\"plan\\":\\"pro\\"}'],
    ['%7B%22token%22%3A%5B%22abc123xyz%22%5D%7D&x=1', '%7B%22token%22%3A[redacted]&x=1'],
  ])('redacts %j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
  });

  it('redacts a pretty-printed list', () => {
    const out = redactString(JSON.stringify({ token: ['abc123xyz', { deep: 'def456' }], plan: 'pro' }, null, 2));
    expect(out).toBe('{\n  "token": [redacted],\n  "plan": "pro"\n}');
  });

  it('redacts a list the text cuts off', () => {
    expect(redactString('{"token":["abc123xyz","def4')).toBe('{"token":[redacted]');
  });

  it('keeps the brackets around a bare value', () => {
    expect(redactString('{"token":123456}')).toBe('{"token":[redacted]}');
    expect(redactString('{"a":{"token":123456}} next')).toBe('{"a":{"token":[redacted]}} next');
    expect(redactString('[{ token: abc123 }]')).toBe('[{ token=[redacted] }]');
  });

  it('still redacts a value with a bracket inside it whole', () => {
    expect(redactString('password=hun}ter2 now')).toBe('password=[redacted] now');
    expect(redactString('password=hun[ter]2 now')).toBe('password=[redacted] now');
    expect(redactString('password=[hun]ter2 now')).toBe('password=[redacted] now');
  });
});

describe('a quoted value is redacted whole, however long and however it is quoted', () => {
  it('redacts past 512 characters', () => {
    const long = Array.from({ length: 200 }, (_, i) => `part${i} `).join('');
    expect(redactString(`{"password":"${long}","plan":"pro"}`)).toBe('{"password":"[redacted]","plan":"pro"}');
  });

  it('redacts to the end of the line when the quote never closes', () => {
    expect(redactString('{"password":"hunter 2 and mo')).toBe('{"password":"[redacted]');
    expect(redactString('password="hunter 2\nat foo')).toBe('password="[redacted]\nat foo');
  });

  it('ends a value at the quote that closes it', () => {
    expect(redactString(String.raw`password="C:\\" secret="abc123xyz" x`)).toBe('password="[redacted]" secret="[redacted]" x');
    expect(redactString(`<a href="/r?token=x"title="password: abc123xyz">`)).toBe(
      '<a href="/r?token=[redacted]"title="password=[redacted]">',
    );
    expect(redactString(String.raw`password="C:\\" - token: "abc123xyz"`)).toBe('password="[redacted]" - token: "[redacted]"');
    expect(redactString(`token=x"password":"abc123xyz"`)).toBe('token=[redacted]"password":"[redacted]"');
    expect(redactString('user_id[password]=abcdefgh!abc123xyz')).toBe('user_id[password]=[redacted]');
  });

  it('redacts JSON stringified two and three times', () => {
    let text = JSON.stringify({ password: 'hun"ter 2', plan: 'pro' });
    for (let i = 0; i < 3; i++) {
      const out = redactString(text);
      expect(out).not.toMatch(/hun|ter/);
      expect(out).toContain('pro');
      // As `util.inspect` prints it: single quotes, every backslash doubled.
      expect(redactString(`'${text.replace(/\\/g, '\\\\')}'`)).not.toMatch(/hun|ter/);
      text = JSON.stringify(text);
    }
  });

  it('reads the arrow of a printed Map, and == and :=', () => {
    expect(redactString("Map(1) { 'token' => 'abc123xyz' }")).toBe("Map(1) { 'token' => '[redacted]' }");
    expect(redactString('token == abc123xyz')).toBe('token == [redacted]');
    expect(redactString('token := abc123xyz')).toBe('token := [redacted]');
    expect(redactString('token======abc123xyz')).toBe('token======[redacted]');
  });
});

describe('a quote inside a bare value does not end it', () => {
  it.each([
    ["token=b'abc123xyz'", "token=[redacted]'"],
    ["next=/x?token=Oe1'Pi9'Ua3&plan=pro", 'next=/x?token=[redacted]&plan=pro'],
    ["next=%3Ftoken%3DOe1'Pi9'Ua3%26plan%3Dpro", 'next=%3Ftoken%3D[redacted]%26plan%3Dpro'],
    ["fetch('/x?token=abc123xyz').then(run)", "fetch('/x?token=[redacted]').then(run)"],
    [`{"url":"/x?token=abc123xyz","plan":"pro"}`, `{"url":"/x?token=[redacted]","plan":"pro"}`],
  ])('%j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
  });
});

describe('#7 a password inside a connection address', () => {
  it.each([
    ['postgres://admin:hunter2@localhost:5432/db', 'postgres://[redacted]@localhost:5432/db'],
    ['redis://:hunter2@10.0.0.3:6379', 'redis://[redacted]@10.0.0.3:6379'],
    ['mongodb+srv://u:hunter2@db.example.com/x?w=1', 'mongodb+srv://[redacted]@db.example.com/x?w=1'],
    ['connect "amqp://u:hunter2@mq" failed', 'connect "amqp://[redacted]@mq" failed'],
    ['postgres://admin:hun@ter2@localhost/db', 'postgres://[redacted]@localhost/db'],
    ['redis://:hun/ter2@localhost:6379', 'redis://[redacted]@localhost:6379'],
    ['postgres://admin:h@n/ter2@localhost/db', 'postgres://[redacted]@localhost/db'],
    ['postgres://admin:hunter2/@localhost/db', 'postgres://[redacted]@localhost/db'],
    // An `@` right after a slash starts a path: an npm scope, a handle.
    ['https://admin:hunter2@registry.example.com/@scope/pkg', 'https://[redacted]@registry.example.com/@scope/pkg'],
    ['smtp://me@example.com:hunter2@localhost:25', 'smtp://[redacted]@localhost:25'],
    ['postgres://admin:123456@localhost/db', 'postgres://[redacted]@localhost/db'],
    ['postgres:\\/\\/admin:hunter2@localhost\\/db', 'postgres:\\/\\/[redacted]@localhost\\/db'],
  ])('redacts %j', (input, expected) => {
    expect(redactString(input)).toBe(expected);
  });

  it.each([1, 2])('redacts one encoded %i times', (times) => {
    const url = 'postgres://admin:hun%40ter2@localhost:5432/db';
    const out = redactString(`url=${encode(url, times)}&x=1`);
    expect(out).toBe(`url=${encode('postgres://', times)}[redacted]${encode('@localhost:5432/db', times)}&x=1`);
  });

  it('redacts an encoded one whose user is an email', () => {
    for (const scheme of ['smtp://', 'mongodb+srv://']) {
      expect(redactString(`url=${encode(`${scheme}jo@example.com:hunter2@localhost:25`)}&x=1`)).toBe(
        `url=${encode(scheme)}[redacted]${encode('@localhost:25')}&x=1`,
      );
    }
  });

  it('leaves an address with a port and no password alone', () => {
    for (const benign of [
      'http://localhost:3000/a?b=1',
      'http://[::1]:3000/a',
      'webpack-internal:///(rsc)/./node_modules/foo/index.js',
      'https://cdn.example.com/npm/vue@3/dist/vue.js',
      'http://localhost:3000/npm/vue@3/dist/vue.js',
      'https://example.com:8443?x=1#y',
    ]) {
      expect(redactString(benign), benign).toBe(benign);
    }
    expect(redactString('http://localhost:3000/x?to=a@b.com')).toBe('http://localhost:3000/x?to=[email:redacted]');
  });
});

describe('a second sweep changes nothing', () => {
  it.each([
    'next=%2Freset%3Ftoken%3Dabc123xyz%26step%3D2',
    'input=%7B%22password%22%3A%22hunter2%22%7D',
    '{"token":["abc123xyz"],"password":"x","secret":5}',
    '{"a":{"token":123456}} next',
    `password: hunter2, uid=FIREBASEUID12345; invite_code=AB12CD ${FAKE_JWT} Bearer abc.def`,
    `a@b.com ${FAKE_STRIPE_KEY} postgres://u:p@localhost/db`,
    'cookie: a=1; b=2\nx-forwarded-for: 203.0.113.7, 10.0.0.1',
    'user[password]=hunter2&x=1',
    'token == abc',
  ])('for %j', (input) => {
    const once = redactString(input);
    expect(once).not.toBe(input);
    expect(redactString(once)).toBe(once);
  });
});

describe('ordinary text is left alone', () => {
  it.each([
    'Unexpected token: }',
    'fluid%3D12345678910',
    'token_count%3D5',
    '{"refresh_token":null,"is_secret":true}',
    '%7B%22refresh_token%22%3Anull%2C%22is_secret%22%3Atrue%7D',
    'cookieConsent=granted passwordPolicy=strict',
    'message forwarded: yes',
    'password=""',
    'token === null',
    'if (token == undefined || !password => false)',
    '100%25 of tokens used',
  ])('%j', (text) => {
    expect(redactString(text)).toBe(text);
  });
});
