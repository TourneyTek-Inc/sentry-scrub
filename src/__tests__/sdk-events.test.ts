import {
  BrowserClient,
  addBreadcrumb,
  captureException,
  createTransport,
  defaultStackParser,
  getCurrentScope,
  setCurrentClient,
  setUser,
  startInactiveSpan,
  startSpan,
  withStaticSpan,
} from '@sentry/browser';
import { afterEach, describe, expect, it } from 'vitest';
import { createScrubber, scrubSentryEvent, scrubSentrySpan, type ScrubbableSpan } from '../index.js';

/**
 * sentry-scrub#15 findings 2, 4 and 8, on events and spans the REAL
 * Sentry SDK built. Hand-written events missed all three: the SDK turns
 * bytes into numbered objects, puts spans in the transaction and sends
 * lone spans past both event hooks. What is checked is the payload of
 * each item in the envelope, the last thing before the network.
 */

type Item = Record<string, any>;
type BrowserClientOptions = ConstructorParameters<typeof BrowserClient>[0];

/** Node globals this library's own types leave out: it runs in browsers too. */
const { Buffer, TextDecoder, TextEncoder } = globalThis as unknown as {
  Buffer: { from(text: string): Uint8Array };
  TextDecoder: new () => { decode(bytes: Uint8Array): string };
  TextEncoder: new () => { encode(text: string): Uint8Array };
};

/** Start an SDK client whose envelopes are collected instead of sent. */
function start(options: Partial<BrowserClientOptions>) {
  const envelopes: string[] = [];
  const client = new BrowserClient({
    dsn: 'https://public@sentry.example.com/1',
    integrations: [],
    stackParser: defaultStackParser,
    sampleRate: 1,
    tracesSampleRate: 1,
    transport: (transportOptions) =>
      createTransport(transportOptions, (request) => {
        envelopes.push(typeof request.body === 'string' ? request.body : new TextDecoder().decode(request.body));
        return Promise.resolve({ statusCode: 200 });
      }),
    ...options,
  });
  setCurrentClient(client);
  client.init();
  /** Every item payload sent, with its type. */
  const payloads = async (): Promise<Array<[type: string, payload: Item]>> => {
    await client.flush(2000);
    return envelopes.flatMap((envelope) => {
      const [, ...items] = envelope.split('\n').filter(Boolean).map((line) => JSON.parse(line) as Item);
      return items.flatMap((item, i) => (i % 2 ? [[items[i - 1]!.type as string, item] as [string, Item]] : []));
    });
  };
  return {
    /** Every payload as one string: what a leak is looked for in. */
    sent: async () => JSON.stringify((await payloads()).map(([, payload]) => payload)),
    /** The payloads of one item type. */
    items: async (type: string) => (await payloads()).filter(([t]) => t === type).map(([, payload]) => payload),
  };
}

/** The SDK keeps its client and scopes on the global object: drop them, so no test sees another's data. */
afterEach(() => {
  delete (globalThis as { __SENTRY__?: unknown }).__SENTRY__;
});

/** The error a page throws from an inline script: its frames carry the page's own address. */
function errorAt(url: string): Error {
  const error = new Error('boom');
  error.stack = `Error: boom\n    at submit (${url}:10:5)\n    at main (https://app.example.com/assets/app.js:1:2)`;
  return error;
}

describe('#4 stack frames', () => {
  it("scrubs the page address in each frame's file name", async () => {
    const sdk = start({ beforeSend: (event) => scrubSentryEvent(event) });
    captureException(errorAt('https://app.example.com/reset?token=abc123xyz&email=jo@example.com'));

    expect(await sdk.sent()).not.toMatch(/abc123xyz|jo@example/);
    const [event] = await sdk.items('event');
    const frames = event!.exception.values[0].stacktrace.frames;
    expect(frames.map((f: Item) => f.filename)).toEqual([
      'https://app.example.com/assets/app.js',
      'https://app.example.com/reset?token=[redacted]&email=[email:redacted]',
    ]);
    expect(frames[1]).toMatchObject({ function: 'submit', lineno: 10, colno: 5 });
  });

  it('scrubs abs_path and module too, and leaves ordinary paths byte-identical', () => {
    const ordinary = {
      filename: 'app:///_next/server/chunks/[root-of-the-server]__0a1b.js',
      abs_path: '/srv/node_modules/.pnpm/next@15.1.0_react-dom@19.0.0_react@19.0.0/node_modules/next/dist/server.js',
      module: '@scope/pkg:dist.token',
      function: 'Object.token',
      lineno: 1,
    };
    const event = {
      exception: {
        values: [
          {
            value: 'x',
            stacktrace: {
              frames: [
                { filename: 'a.js', abs_path: '/x?token=abc123xyz', module: 'x?token=abc123xyz' },
                { ...ordinary },
              ],
            },
          },
        ],
      },
    };
    const frames = scrubSentryEvent(event).exception.values[0]!.stacktrace.frames;
    expect(frames[0]).toEqual({ filename: 'a.js', abs_path: '/x?token=[redacted]', module: 'x?token=[redacted]' });
    expect(frames[1]).toEqual(ordinary);
  });
});

describe('#8 bytes the SDK has already turned into numbered objects', () => {
  const secret = 'password is hunter2!';
  const bytes = () => new TextEncoder().encode(secret);

  /** Any run of numbers that decodes to the secret, however it was written. */
  const decoded = (sent: string) =>
    (sent.match(/(?:"\d+":)?-?\d+(?:,(?:"\d+":)?-?\d+)+/g) ?? [])
      .map((run) => String.fromCharCode(...run.split(',').map((pair) => Number(pair.split(':').pop()) & 0xffff)))
      .join('\n');

  it.each<[string, () => unknown]>([
    ['Uint8Array', bytes],
    ['Uint8ClampedArray', () => new Uint8ClampedArray(bytes())],
    ['Int8Array', () => new Int8Array(bytes())],
    ['Buffer', () => Buffer.from(secret)],
  ])('replaces a %s wherever it was attached', async (_name, make) => {
    const sdk = start({ normalizeDepth: 6, beforeSend: (event) => scrubSentryEvent(event) });
    getCurrentScope().setExtra('payload', make());
    getCurrentScope().setContext('upload', { body: make() });
    addBreadcrumb({ message: 'sent', data: { body: make() } });
    captureException(new Error('boom'));

    const sent = await sdk.sent();
    expect(decoded(sent)).not.toContain('hunter2');
    const [event] = await sdk.items('event');
    expect(event!.extra.payload).toBe('[binary:20 bytes]');
    expect(event!.contexts.upload.body).toBe('[binary:20 bytes]');
    expect(event!.breadcrumbs[0].data.body).toBe('[binary:20 bytes]');
  });

  it("allows for the SDK's own last entry when there are too many bytes", async () => {
    const sdk = start({ normalizeDepth: 6, normalizeMaxBreadth: 16, beforeSend: (event) => scrubSentryEvent(event) });
    getCurrentScope().setExtra('payload', bytes());
    getCurrentScope().setExtra('buffer', Buffer.from(secret));
    captureException(new Error('boom'));

    const [event] = await sdk.items('event');
    expect(event!.extra).toEqual({ payload: '[binary:16+ bytes]', buffer: '[binary:16+ bytes]' });
  });

  it('leaves other numbered objects alone', () => {
    const { scrubValue } = createScrubber();
    for (const value of [{ 0: 'a', 1: 'b' }, { 1: 5, 2: 6 }, { 0: 300, 1: 5 }, { 0: 1.5, 1: 1, 2: 1, 3: 1 }, { 0: 1, x: 2 }, {}, { 0: 5, 1: 3, 2: 8 }]) {
      expect(scrubValue(value)).toEqual(value);
    }
  });
});

const PRIVATE = {
  'url.full': 'https://app.example.com/reset?token=abc123xyz',
  'url.query': 'token=abc123xyz&page=2',
  'http.request.header.cookie.sid': 'abc123xyz',
  'http.request.header.x_forwarded_for': '203.0.113.7',
  'http.request.body.data': '{"note":"private words"}',
  'client.address': '203.0.113.7',
  'network.peer.address': '203.0.113.7',
  'net.peer.ip': '203.0.113.7',
  'http.client_ip': '203.0.113.7',
  'user.id': 'visitor-one',
  'user.email': 'jo@example.com',
  'user.name': 'Jo Bloggs',
  'user.ip_address': '203.0.113.7',
};
const ORDINARY = { 'http.request.method': 'GET', 'http.response.status_code': 200, 'user_agent.original': 'Firefox', cached: true };
const SCRUBBED = {
  'url.full': 'https://app.example.com/reset?token=[redacted]',
  'url.query': 'token=[redacted]&page=2',
  'http.request.header.cookie.sid': '[redacted]',
  'http.request.header.x_forwarded_for': '[redacted]',
  'http.request.body.data': '[body-dropped]',
  'client.address': '[redacted]',
  'network.peer.address': '[redacted]',
  'net.peer.ip': '[redacted]',
  'http.client_ip': '[redacted]',
  'user.id': '[user:redacted]',
  'user.email': '[email:redacted]',
  'user.name': '[user:redacted]',
  'user.ip_address': '[redacted]',
};
const LEAK = /abc123xyz|203\.0\.113\.7|visitor-one|jo@example|Jo Bloggs|private words/;

/** A page load with a request inside it and a link to another span, all carrying private data. */
function trace() {
  startSpan({ name: 'GET /reset?token=abc123xyz', attributes: { ...PRIVATE, ...ORDINARY } }, (root) => {
    const child = startInactiveSpan({
      name: 'GET https://api.example.com/users/jo@example.com',
      op: 'http.client',
      attributes: { ...PRIVATE, ...ORDINARY },
      links: [{ context: root.spanContext(), attributes: { 'sentry.link.type': 'previous_trace', ...PRIVATE } }],
    });
    child.setStatus({ code: 2, message: 'failed for jo@example.com' });
    child.end();
  });
}

/** Spans as they travel on their own, with each attribute's value unwrapped from its type. */
async function streamed(sdk: ReturnType<typeof start>): Promise<Item[]> {
  const spans = (await sdk.items('span')).flatMap((payload) => payload.items as Item[]);
  return spans.map((span) => ({
    ...span,
    attributes: Object.fromEntries(Object.entries(span.attributes).map(([k, v]) => [k, (v as Item).value])),
  }));
}

describe('#2 tracing', () => {
  it('scrubs the spans and the trace of a transaction, with beforeSendTransaction alone', async () => {
    const sdk = start({ traceLifecycle: 'static', beforeSendTransaction: (event) => scrubSentryEvent(event) });
    trace();

    expect(await sdk.sent()).not.toMatch(LEAK);
    const [event] = await sdk.items('transaction');
    expect(event!.transaction).toBe('GET /reset?token=[redacted]');
    expect(event!.contexts.trace.data).toMatchObject({ ...SCRUBBED, ...ORDINARY });
    expect(event!.contexts.trace.trace_id).toMatch(/^[0-9a-f]{32}$/);
    const [span] = event!.spans;
    expect(span).toMatchObject({
      op: 'http.client',
      description: 'GET https://api.example.com/users/[email:redacted]',
      data: { ...SCRUBBED, ...ORDINARY },
    });
    expect(span.links[0].attributes).toMatchObject({ 'sentry.link.type': 'previous_trace', ...SCRUBBED });
    expect(span.span_id).toMatch(/^[0-9a-f]{16}$/);
    expect(typeof span.start_timestamp).toBe('number');
  });

  it('gives the same transaction when beforeSendSpan has scrubbed the spans first', async () => {
    const { scrubSentrySpan: scrubSpan } = createScrubber();
    let before = '';
    const sdk = start({
      traceLifecycle: 'static',
      beforeSendSpan: withStaticSpan(scrubSpan),
      beforeSendTransaction: (event) => {
        before = JSON.stringify([event.spans, event.contexts?.trace]);
        return scrubSentryEvent(event);
      },
    });
    trace();

    const [event] = await sdk.items('transaction');
    expect(before).not.toMatch(LEAK);
    expect(JSON.stringify([event!.spans, event!.contexts.trace])).toBe(before);
  });

  it('scrubs a lone span, which no event hook sees', async () => {
    const { scrubSentrySpan: scrubSpan } = createScrubber();
    const sdk = start({
      traceLifecycle: 'static',
      beforeSendTransaction: (event) => scrubSentryEvent(event),
      beforeSendSpan: withStaticSpan(scrubSpan),
    });
    startInactiveSpan({
      name: 'click on jo@example.com',
      op: 'ui.interaction.click',
      attributes: { ...PRIVATE, ...ORDINARY },
      experimental: { standalone: true },
    }).end();

    expect(await sdk.sent()).not.toMatch(LEAK);
    const [span] = await streamed(sdk);
    expect(span).toMatchObject({ name: 'click on [email:redacted]', attributes: { ...SCRUBBED, ...ORDINARY } });
  });

  it('scrubs streamed spans, the default in SDK 11, with the user the SDK adds to each', async () => {
    const { scrubSentrySpan: scrubSpan } = createScrubber();
    const sdk = start({ beforeSendSpan: scrubSpan });
    setUser({ id: 'visitor-one', email: 'jo@example.com', username: 'Jo Bloggs', ip_address: '203.0.113.7' });
    trace();

    expect(await sdk.sent()).not.toMatch(LEAK);
    const spans = await streamed(sdk);
    expect(spans.map((span) => span.name).sort()).toEqual([
      'GET /reset?token=[redacted]',
      'GET https://api.example.com/users/[email:redacted]',
    ]);
    for (const span of spans) expect(span.attributes).toMatchObject({ ...SCRUBBED, ...ORDINARY });
    expect(spans.find((span) => span.status === 'error')!.attributes['sentry.status.message']).toBe(
      'failed for [email:redacted]',
    );
  });
});

describe('#2 scrubSentrySpan', () => {
  it('scrubs both shapes in place and returns the same span', () => {
    const child: ScrubbableSpan = { description: 'GET /?token=abc123xyz', data: { 'user.id': 'visitor-one' } };
    const streamed: ScrubbableSpan = { name: 'GET /?token=abc123xyz', attributes: { 'user.id': 'visitor-one' } };
    expect(scrubSentrySpan(child)).toBe(child);
    expect(scrubSentrySpan(streamed)).toBe(streamed);
    expect(child).toEqual({ description: 'GET /?token=[redacted]', data: { 'user.id': '[user:redacted]' } });
    expect(streamed).toEqual({ name: 'GET /?token=[redacted]', attributes: { 'user.id': '[user:redacted]' } });
  });

  it('changes nothing on a second pass', () => {
    const span = { description: 'GET /?token=abc123xyz', data: { ...PRIVATE, ...ORDINARY }, status: 'ok' };
    const once = JSON.stringify(scrubSentrySpan(span));
    expect(once).not.toMatch(LEAK);
    expect(JSON.stringify(scrubSentrySpan(span))).toBe(once);
  });

  it('blanks what it cannot scrub, and never throws or returns null: the SDK would send the original', () => {
    const throwing = {
      span_id: 'abc',
      get description(): string {
        throw new Error('no');
      },
      get data(): object {
        throw new Error('no');
      },
    };
    expect(scrubSentrySpan(throwing)).toEqual({ span_id: 'abc', description: '[scrub-error]', data: {} });

    const frozen = Object.freeze({
      span_id: 'abc',
      name: 'GET /?token=abc123xyz',
      attributes: Object.freeze({ 'user.id': 'visitor-one' }),
      links: Object.freeze([Object.freeze({ span_id: 'def', attributes: Object.freeze({ 'user.id': 'visitor-one' }) })]),
    });
    const out = scrubSentrySpan(frozen);
    expect(out.span_id).toBe('abc');
    expect(JSON.stringify(out)).not.toMatch(LEAK);

    const hostile = new Proxy({} as ScrubbableSpan, {
      get: (_target, key) => {
        if (key === 'description') throw new Error('no');
        return undefined;
      },
      set: () => false,
      ownKeys: () => {
        throw new Error('no');
      },
    });
    expect(scrubSentrySpan(hostile)).toEqual({ description: '[scrub-error]' });
  });

  it('keeps AI token counts, which only look like tokens by name', () => {
    const counts = { 'gen_ai.usage.input_tokens': 1200, 'gen_ai.usage.output_tokens.reasoning': 7, 'gen_ai.request.max_tokens': 4096 };
    expect(scrubSentrySpan({ data: { ...counts } }).data).toEqual(counts);
    expect(scrubSentryEvent({ contexts: { trace: { data: { ...counts } } } }).contexts.trace.data).toEqual(counts);
    expect(scrubSentrySpan({ data: { 'ai.auth_token': 123456 } }).data).toEqual({ 'ai.auth_token': '[redacted]' });
    expect(scrubSentrySpan({ data: { refresh_token: 123456, tokens: [123456] } }).data).toEqual({
      refresh_token: '[redacted]',
      tokens: '[redacted]',
    });
  });

  it('keeps the request body when the scrubber is told to', () => {
    const scrubber = createScrubber({ dropRequestBody: false });
    const span = scrubber.scrubSentrySpan({ data: { 'http.request.body.data': '{"password":"hunter2","plan":"pro"}' } });
    expect(span.data).toEqual({ 'http.request.body.data': '{"password":"[redacted]","plan":"pro"}' });
  });
});

