import { describe, expect, it } from 'vitest';
import { createScrubber, defaultKeys, defaultRules, keyValueRule, redactString } from '../index.js';

/** sentry-scrub#15 findings 9, 10, 12 and 13. */
const { scrubValue } = createScrubber();

describe('#9 the README example', () => {
  const example = createScrubber({
    keys: {
      identifier: new RegExp(`${defaultKeys.identifier.source}|player[_-]?id`, 'i'),
      code: new RegExp(`${defaultKeys.code.source}|join[_-]?code|tournament[_-]?code`, 'i'),
    },
    rules: [
      ...defaultRules,
      keyValueRule({ name: 'playerIds', keys: ['player_id'], placeholder: '[user:redacted]' }),
      keyValueRule({
        name: 'joinCodes',
        keys: ['join_code', 'tournament_code'],
        placeholder: '[code:redacted]',
        minValueLength: 4,
      }),
    ],
  });

  it.each([
    ['[user:redacted]', ['uid', 'firebaseUid', 'user_id', 'account_id', 'customer_id', 'member_id', 'player_id']],
    ['[code:redacted]', ['invite_code', 'access_code', 'referral_code', 'join_code', 'tournament_code']],
  ])('gives %s in both forms', (placeholder, names) => {
    for (const name of names) {
      expect(example.scrubValue({ [name]: 'AB12CD34EF' }), name).toEqual({ [name]: placeholder });
      expect(example.redactString(`${name}=AB12CD34EF`), name).toBe(`${name}=${placeholder}`);
    }
  });

  it('gives the output it documents', () => {
    expect(example.redactString('join_code=9F2K1 expired')).toBe('join_code=[code:redacted] expired');
  });
});

describe('#10 a number under an email key', () => {
  it.each(['emailCode', 'email_code', 'emailOtp', 'emailPin', 'emailVerification', 'emailSentCode', 'emailCountryCode'])(
    'is redacted: %s',
    (key) => {
      expect(scrubValue({ [key]: 482913 })).toEqual({ [key]: '[email:redacted]' });
    },
  );

  it.each(['emailCount', 'email_count', 'emailsSent', 'totalEmails', 'emails', 'maxEmailLength'])(
    'is kept when it is a count: %s',
    (key) => {
      expect(scrubValue({ [key]: 5 })).toEqual({ [key]: 5 });
      expect(scrubValue({ [key]: 'a' })).toEqual({ [key]: '[email:redacted]' });
    },
  );
});

describe('#12 provider keys', () => {
  // Built from parts, so that no scanner takes them for real ones.
  const keys = [
    ['sk-proj-', 'Ab3dEf6hIj9kLm2nOp5q_-Rs8'],
    ['sk-ant-', 'api03-Ab3dEf6hIj9kLm2nOp5q'],
    ['ghp_', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3d'],
    ['gho_', 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3d'],
    ['github_pat_', '11ABCDE0Y0abcdefghij_klmnopqrstuv'],
    ['xoxb-', '123456789012-abcdefGHIJKL'],
    ['AKIA', 'Z7Q2M4N6P8R0S1T3'],
    ['sk_live_', 'abcdef123456'],
  ].map((parts) => parts.join(''));

  it.each(keys)('redacts %s', (key) => {
    expect(redactString(`call with ${key} failed`)).toBe('call with [key:redacted] failed');
    expect(redactString(`next=%2F%3Fk%3D${key}%26a%3D1`)).toBe('next=%2F%3Fk%3D[key:redacted]%26a%3D1');
  });

  it.each(['sk-loading-spinner-container', 'the task-proj-management-overview', 'akiak', 'xoxb', 'ghp_x'])(
    'leaves %s alone',
    (text) => {
      expect(redactString(text)).toBe(text);
    },
  );
});

describe('#13 identifiers with a word before them', () => {
  it.each(['firebase_uid', 'firebaseUid', 'host_uid', 'hostUid', 'uid'])('redacts the object key %s', (key) => {
    expect(scrubValue({ [key]: 'x1' })).toEqual({ [key]: '[user:redacted]' });
  });

  it.each(['firebase_uid', 'firebaseUid'])('redacts %s in text', (key) => {
    expect(redactString(`${key}=FIREBASEUID12345`)).toBe(`${key}=[user:redacted]`);
  });

  it.each(['fluid', 'druid', 'guid', 'uidCount'])('leaves %s alone', (key) => {
    expect(scrubValue({ [key]: 'x1' })).toEqual({ [key]: 'x1' });
  });
});
