import { describe, expect, it } from 'vitest';
import { scrubSentryEvent, createScrubber } from '../index.js';

/**
 * Parts of a Sentry event the 1.0 walk never visited (sentry-scrub#9
 * findings 3, 6 and 10). Each fails on 84c05ad.
 */

const NodeBuffer = (globalThis as unknown as { Buffer: { from(text: string): Uint8Array } }).Buffer;
const { scrubValue } = createScrubber();

describe('#3 the whole event is walked', () => {
  it('sweeps tags', () => {
    const event = scrubSentryEvent({ tags: { url: '/reset/someone@example.com', env: 'production' } });
    expect(event.tags).toEqual({ url: '/reset/[email:redacted]', env: 'production' });
  });

  it('sweeps the transaction name (a raw path without router instrumentation)', () => {
    const event = scrubSentryEvent({ transaction: '/reset/someone@example.com' });
    expect(event.transaction).toBe('/reset/[email:redacted]');
  });

  it('sweeps logentry message and params', () => {
    const event = scrubSentryEvent({
      logentry: { message: 'no account for someone@example.com', params: ['other@example.com', 3] },
    });
    expect(event.logentry).toEqual({
      message: 'no account for [email:redacted]',
      params: ['[email:redacted]', 3],
    });
  });

  it("scrubs stack frames' local variables (includeLocalVariables)", () => {
    const event = scrubSentryEvent({
      exception: {
        values: [
          {
            value: 'login failed',
            stacktrace: {
              frames: [
                { vars: { email: 'someone@example.com', password: 'hunter2', attempts: 2 } },
                { vars: { note: 'reset for other@example.com' } },
                {},
              ],
            },
          },
        ],
      },
    });
    const frames = event.exception?.values?.[0]?.stacktrace?.frames;
    expect(frames?.[0]?.vars).toEqual({ email: '[email:redacted]', password: '[redacted]', attempts: 2 });
    expect(frames?.[1]?.vars).toEqual({ note: 'reset for [email:redacted]' });
  });

  it('redacts the client-IP headers a proxy adds', () => {
    const event = scrubSentryEvent({
      request: {
        headers: {
          'x-forwarded-for': '203.0.113.7, 10.0.0.1',
          'X-Real-IP': '203.0.113.7',
          'cf-connecting-ip': '203.0.113.7',
          'true-client-ip': '203.0.113.7',
          'x-vercel-forwarded-for': '203.0.113.7',
          'x-vercel-proxied-for': '203.0.113.7',
          forwarded: 'for=203.0.113.7',
          accept: 'text/html',
        },
      },
    });
    expect(event.request?.headers).toEqual({
      'x-forwarded-for': '[redacted]',
      'X-Real-IP': '[redacted]',
      'cf-connecting-ip': '[redacted]',
      'true-client-ip': '[redacted]',
      'x-vercel-forwarded-for': '[redacted]',
      'x-vercel-proxied-for': '[redacted]',
      forwarded: '[redacted]',
      accept: 'text/html',
    });
  });

  it('judges each value of the [[key, value]] query_string by its own key', () => {
    const event = scrubSentryEvent({
      request: {
        query_string: [
          ['password', 'hunter2'],
          ['next', '/home'],
          ['to', 'someone@example.com'],
        ],
      },
    });
    expect(event.request?.query_string).toEqual([
      ['password', '[redacted]'],
      ['next', '/home'],
      ['to', '[email:redacted]'],
    ]);
  });
});

describe('#6 binary data is not walked byte by byte', () => {
  it.each([
    ['a Buffer', NodeBuffer.from('someone@example.com'), 19],
    ['a Uint8Array', Uint8Array.from([97, 64, 98, 46, 99, 111]), 6],
    ['a DataView', new DataView(new ArrayBuffer(4)), 4],
    ['an ArrayBuffer', new ArrayBuffer(5), 5],
    ['a serialised Buffer', { type: 'Buffer', data: [97, 64, 98, 46, 99, 111, 109] }, 7],
  ])('replaces %s with its length', (_name, value, length) => {
    expect(scrubValue({ body: value })).toEqual({ body: `[binary:${length} bytes]` });
  });

  it('still redacts a binary value under a secret key', () => {
    expect(scrubValue({ signature: NodeBuffer.from('abc') })).toEqual({ signature: '[redacted]' });
  });

  it('replaces a webhook body attached to extra', () => {
    const event = scrubSentryEvent({ extra: { rawBody: NodeBuffer.from('{"email":"someone@example.com"}') } });
    expect(event.extra).toEqual({ rawBody: '[binary:31 bytes]' });
  });
});

describe('#10 object keys are swept', () => {
  it('redacts a map keyed by email, keeping every entry', () => {
    const event = scrubSentryEvent({
      extra: { byUser: { 'alice@example.com': 3, 'bob@example.com': 4, total: 7 } },
    });
    expect(event.extra).toEqual({
      byUser: { '[email:redacted]': 3, '[email:redacted]#2': 4, total: 7 },
    });
  });

  it('never drops an entry when a redacted key meets one already there', () => {
    const out = scrubValue({ '[email:redacted]': 'a', 'a@b.com': 2, '[email:redacted]#2': 'b' });
    expect(Object.keys(out as object)).toEqual(['[email:redacted]', '[email:redacted]#2', '[email:redacted]#2#2']);
    expect((out as Record<string, unknown>)['[email:redacted]#2']).toBe(2);
  });

  it('leaves ordinary keys as they are', () => {
    expect(scrubValue({ level: 3, blindLevel: 'L4' })).toEqual({ level: 3, blindLevel: 'L4' });
  });
});
