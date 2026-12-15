import { describe, expect, it } from 'vitest';
import { createScrubber, defaultRules, scrubSentryEvent, type ScrubbableEvent } from '../index.js';

/**
 * sentry-scrub#9 findings 9 (never throws) and 11 (key matching). Each
 * test that changes behaviour fails on 84c05ad; the guards beside them
 * pin what must not change.
 */

const { scrubValue } = createScrubber();
/** An event no SDK would send, for direct callers. */
const odd = (event: Record<string, unknown>) => event as ScrubbableEvent;

describe('#9 never throws, and never ships what it could not scrub', () => {
  it('sweeps a request that is a string', () => {
    const event = scrubSentryEvent(odd({ request: 'GET /x?to=someone@example.com' }));
    expect(event.request).toBe('GET /x?to=[email:redacted]');
  });

  it('scrubs exception.values that is not an array', () => {
    const event = scrubSentryEvent(odd({ exception: { values: { value: 'someone@example.com' } } }));
    expect(event.exception).toEqual({ values: { value: '[email:redacted]' } });
  });

  it('scrubs breadcrumbs that are not an array, and skips null entries', () => {
    expect(scrubSentryEvent(odd({ breadcrumbs: 'someone@example.com' })).breadcrumbs).toBe('[email:redacted]');
    const event = scrubSentryEvent(odd({ breadcrumbs: [null, { message: 'to someone@example.com' }] }));
    expect(event.breadcrumbs).toEqual([null, { message: 'to [email:redacted]' }]);
  });

  it('replaces a value whose getter throws, and keeps the rest', () => {
    const extra = {
      get boom(): string {
        throw new Error('getter');
      },
      ok: 'someone@example.com',
    };
    expect(scrubSentryEvent({ extra }).extra).toEqual({ boom: '[scrub-error]', ok: '[email:redacted]' });
  });

  it('replaces an object whose keys cannot be listed', () => {
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error('ownKeys');
        },
      },
    );
    expect(scrubValue({ hostile, plan: 'pro' })).toEqual({ hostile: '[scrub-error]', plan: 'pro' });
  });

  it("replaces a consumer rule's throwing match with [scrub-error]", () => {
    const scrubber = createScrubber({
      rules: [
        ...defaultRules,
        {
          name: 'internalId',
          pattern: String.raw`\bINT-\d{4,}\b`,
          replace: () => {
            throw new Error('rule');
          },
        },
      ],
    });
    expect(scrubber.redactString('ticket INT-12345 for someone@example.com')).toBe(
      'ticket [scrub-error] for [email:redacted]',
    );
  });

  it('survives a frozen event and a missing one', () => {
    expect(() => scrubSentryEvent(Object.freeze({ message: 'x', extra: { a: 1 } }))).not.toThrow();
    expect(scrubSentryEvent(null as unknown as ScrubbableEvent)).toBeNull();
    expect(scrubSentryEvent('x' as unknown as ScrubbableEvent)).toBe('x');
  });

  it('narrows a user that is not an object to nothing', () => {
    expect(scrubSentryEvent(odd({ user: 'someone@example.com' })).user).toEqual({});
  });
});

describe('#11 key matching: the named non-secrets come back, every secret stays', () => {
  it('leaves passwordPolicy, cookieConsent, inviterName and a numeric emailCount alone', () => {
    const extra = {
      passwordPolicy: 'at least 8 characters',
      password_policy: 'at least 8 characters',
      cookieConsent: 'granted',
      inviterName: 'Sam',
      emailCount: 5,
    };
    expect(scrubSentryEvent({ extra: { ...extra } }).extra).toEqual(extra);
  });

  it('still redacts every secret, code and email key it redacted before', () => {
    const event = scrubSentryEvent({
      extra: {
        password: 'hunter2',
        newPassword: 'hunter2',
        passwordPolicyToken: 'abc',
        auth_token: 'abc',
        cookie: 'sid=1',
        cookies: 'sid=1',
        invite: 'AB12',
        inviteCode: 'AB12',
        invite_code: 123456,
        inviterId: 'u_123',
        accessCode: '9999',
        email: 'someone@example.com',
        emailAddress: 'someone@example.com',
      },
    });
    expect(event.extra).toEqual({
      password: '[redacted]',
      newPassword: '[redacted]',
      passwordPolicyToken: '[redacted]',
      auth_token: '[redacted]',
      cookie: '[redacted]',
      cookies: '[redacted]',
      invite: '[code:redacted]',
      inviteCode: '[code:redacted]',
      invite_code: '[code:redacted]',
      inviterId: '[code:redacted]',
      accessCode: '[code:redacted]',
      email: '[email:redacted]',
      emailAddress: '[email:redacted]',
    });
  });
});
