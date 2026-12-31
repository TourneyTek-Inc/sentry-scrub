/**
 * PII/secret scrubbing for Sentry events.
 *
 * Why it redacts rather than hashes, why it never throws, and the order
 * of key and value checks: README.md, "The design decisions that matter".
 */

import { buildSweepRegex, defaultRules, type SweepRule } from './rules.js';

/** Key-name patterns. Matched as substrings against the key. */
export interface KeyPatterns {
  /** Keys whose values are secrets outright — never send any form of them. */
  secret: RegExp;
  /** Keys carrying a user identifier — pseudonymous, but not yours to ship. */
  identifier: RegExp;
  /** Keys naming a shareable code. */
  code: RegExp;
  /** Keys naming an email address. */
  email: RegExp;
}

/**
 * Names matched against object keys only. The same names written inside
 * a message (`password=…`) are matched by `SECRET_KEYS` and
 * `defaultRules` in rules.ts. Add a new name in both files, or it is
 * redacted in one form and sent in the other.
 */
export const defaultKeys: KeyPatterns = {
  // The second half are the names a visitor's address travels under: the
  // headers a proxy adds (`x-forwarded-for`, `x-real-ip`,
  // `cf-connecting-ip`, `true-client-ip`, `x-vercel-proxied-for`,
  // `forwarded`) and the attributes of a span (`client.address`,
  // `network.peer.address`, `net.sock.peer.addr`, `user.ip_address`).
  secret: new RegExp(
    [
      'token|secret|password(?![_-]?policy)|authorization|api[_-]?key|signature|cookie(?![_-]?consent)',
      '(?:forwarded|proxied)[_-]?for|^forwarded$|(?:real|connecting)[_-]?ip',
      '(?:client|peer|remote)[._-]?(?:socket[._-]?)?(?:ip|addr)|ip[_-]?addr|^(?:sentry\\.)?user\\.ip$',
    ].join('|'),
    'i',
  ),
  identifier: /(?:(?:\b|_)uid\b|user[_-]?id|account[_-]?id|customer[_-]?id|member[_-]?id)/i,
  code: /(?:invite(?!r[_-]?name)|access[_-]?code|referral[_-]?code)/i,
  email: /email/i,
};

/** `firebaseUid`. Case-sensitive, so that `fluid` is not one, and read as `firebase_uid` by the identifier pattern. */
const CAMEL_UID = /([a-z0-9])Uid(?![a-z])/g;

/** An email key that holds a count (`emailCount`, `emails_sent`), unless it names a code. */
const EMAIL_COUNT = /^(?!.*(?:code|otp|pin)).*(?:count(?!ry)|total|sent|failed|queued|pending|remaining|limit|max|length|emails$)/i;

export interface ScrubOptions {
  /**
   * Key-name patterns for object keys. Each class you give (`secret`,
   * `identifier`, `code`, `email`) replaces the default for that class; a
   * class you leave out keeps it. To add a name and keep the defaults,
   * build on the pattern in {@link defaultKeys}.
   */
  keys?: Partial<KeyPatterns>;
  /**
   * Value-sweep rules, replacing {@link defaultRules} entirely. To extend
   * rather than replace, spread them: `rules: [...defaultRules, myRule]`.
   * Order is most-specific-first.
   */
  rules?: SweepRule[];
  /** Max object nesting before bailing out. @default 8 */
  maxDepth?: number;
  /** Max string length before truncation. @default 2000 */
  maxStringLength?: number;
  /**
   * Drop `request.data` wholesale instead of scrubbing it. Webhook routes
   * verify signatures against the RAW body, so those bodies are
   * attacker-visible signing payloads containing full customer objects —
   * and no scrubber can be trusted to catch every field of a provider
   * payload you don't control.
   * @default true
   */
  dropRequestBody?: boolean;
}

/**
 * Minimal structural view of the Sentry event fields this touches. Typed
 * locally rather than importing `@sentry/core`, so this stays usable from
 * every runtime without taking an SDK dependency (the Next, RN and
 * Electron SDKs ship different, incompatible copies of those types).
 *
 * NO index signatures here, deliberately. A type that HAS one can't
 * accept a type that lacks one, and Sentry's own `ErrorEvent` /
 * `RequestEventData` have none — adding `[k: string]: unknown` for
 * convenience makes every SDK event fail to typecheck against this.
 */
export interface ScrubbableEvent {
  message?: unknown;
  /** The route or operation name; a raw path can carry an email. */
  transaction?: unknown;
  tags?: unknown;
  /** Where `captureMessage` with parameters puts its template and values. */
  logentry?: { message?: unknown; params?: unknown };
  request?: {
    url?: unknown;
    headers?: unknown;
    cookies?: unknown;
    query_string?: unknown;
    data?: unknown;
  };
  exception?: {
    values?: Array<{
      value?: unknown;
      /**
       * A frame's file is a full address for an inline script, query string
       * and all. `vars` holds its local variables (`includeLocalVariables`).
       */
      stacktrace?: { frames?: Array<{ filename?: unknown; abs_path?: unknown; module?: unknown; vars?: unknown }> };
    }>;
  };
  breadcrumbs?: Array<{ message?: unknown; data?: unknown }>;
  extra?: unknown;
  contexts?: unknown;
  /** The child spans of a transaction. */
  spans?: unknown;
  user?: Record<string, unknown>;
}

/**
 * The fields of a span this touches, in both shapes the SDKs use: a
 * child span or lone span has `description` and `data`, a streamed span
 * (SDK 11's default) has `name` and `attributes`.
 */
export interface ScrubbableSpan {
  description?: unknown;
  data?: unknown;
  name?: unknown;
  attributes?: unknown;
  op?: unknown;
  /** `ok`, or the message of the error that ended the span. */
  status?: unknown;
  links?: unknown;
}

export interface Scrubber {
  /** Sweep a free-text string (a message, a stack frame, a URL) for leaks. */
  redactString: (value: string) => string;
  /** Scrub a Sentry event in place and return it. Safe for `beforeSend`. */
  scrubSentryEvent: <T extends ScrubbableEvent>(event: T) => T;
  /**
   * Scrub one span and return it. Safe for `beforeSendSpan`: it never
   * throws and never returns null, because the SDK sends the ORIGINAL
   * span when the hook does either. What cannot be scrubbed is blanked.
   */
  scrubSentrySpan: <T extends ScrubbableSpan>(span: T) => T;
  /** Scrub an arbitrary value, using `key` as the first and strongest signal. */
  scrubValue: (value: unknown, key?: string) => unknown;
}

/** What a value that could not be scrubbed becomes — never the raw value. */
const SCRUB_ERROR = '[scrub-error]';

const hasOwn = (obj: object, key: string) => Object.prototype.hasOwnProperty.call(obj, key);

/** What the SDK puts in place of everything past `normalizeMaxBreadth`, as one last entry. */
const SDK_CUT_OFF = '[MaxProperties ~]';

/** Fewer numbers than this under `0`, `1`, `2`… are a count per seat or table: too few bytes to hold an address. */
const MIN_BYTES = 4;

/** The size of a list of bytes, `1000+` when the SDK cut it off. */
const countBytes = (count: number, last: unknown) => (last === SDK_CUT_OFF ? `${count - 1}+` : `${count}`);

/**
 * The byte length of a binary value, or `undefined` for anything else.
 * Binary is a Buffer, TypedArray, DataView or ArrayBuffer; the
 * `{ type: 'Buffer', data: [...] }` shape a Buffer takes once serialised;
 * or `{ "0": 104, "1": 105, … }`, which is what the SDK has already made
 * of a TypedArray by the time `beforeSend` sees it.
 */
function binaryLength(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  if (ArrayBuffer.isView(value)) return `${value.byteLength}`;
  const tag = Object.prototype.toString.call(value);
  if (tag === '[object ArrayBuffer]' || tag === '[object SharedArrayBuffer]') {
    return `${(value as ArrayBuffer).byteLength}`;
  }
  if (Array.isArray(value)) return undefined;

  const shaped = value as Record<string, unknown>;
  if (shaped.type === 'Buffer' && Array.isArray(shaped.data)) {
    return countBytes(shaped.data.length, shaped.data[shaped.data.length - 1]);
  }

  if (!hasOwn(value, '0')) return undefined;
  const names = Object.keys(value);
  if (names.length < MIN_BYTES) return undefined;
  for (let i = 0; i < names.length; i++) {
    if (names[i] !== `${i}`) return undefined;
    const byte = shaped[i];
    if (i === names.length - 1 && byte === SDK_CUT_OFF) break;
    // Down to -128: an Int8Array holds the same bytes, signed.
    if (typeof byte !== 'number' || !Number.isInteger(byte) || byte < -128 || byte > 255) return undefined;
  }
  return countBytes(names.length, shaped[names.length - 1]);
}

/** What an AI call used (`gen_ai.usage.input_tokens`): a number, and a token of another kind. */
const AI_TOKEN_COUNT = /^(?:gen_)?ai\.[\w.]*(?:tokens|time_to_first_token)/i;

/** Who the visitor is: SDK 11 puts `user.id`, `user.name` and the rest on every span. */
const SPAN_USER = /^(?:sentry\.)?(?:end)?user\./i;
/** The request body as a span attribute, dropped like `request.data`. */
const SPAN_BODY = /^http\.request\.body\.(?:data|content|text)$/i;

/** The fields of an object that can be read, without the ones named in `except`. */
function ownFields(value: object, except: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  try {
    for (const name of Object.keys(value)) {
      if (except.includes(name)) continue;
      try {
        out[name] = (value as Record<string, unknown>)[name];
      } catch {
        // A getter that throws: leave the field out.
      }
    }
  } catch {
    // A Proxy that will not list its keys: nothing can be kept.
  }
  return out;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function createScrubber(options: ScrubOptions = {}): Scrubber {
  const keys: KeyPatterns = { ...defaultKeys, ...options.keys };
  const rules = options.rules ?? defaultRules;
  const maxDepth = options.maxDepth ?? 8;
  const maxString = options.maxStringLength ?? 2000;
  const dropRequestBody = options.dropRequestBody ?? true;

  const sweepRe = buildSweepRegex(rules);
  const byName = new Map(rules.map((r) => [r.name, r]));

  /** Redact FIRST, truncate second (README, "Redact first, truncate second"). */
  function redactString(value: string): string {
    try {
      // The regex is stateful (`g`); reset so a previous call can't cause
      // this one to start mid-string.
      sweepRe.lastIndex = 0;

      const swept = String(value).replace(sweepRe, (...args: unknown[]) => {
        const match = args[0] as string;
        const groups = args[args.length - 1] as Record<string, string | undefined> | undefined;
        if (!groups) return match;

        for (const [name, text] of Object.entries(groups)) {
          if (text === undefined) continue;
          const rule = byName.get(name);
          if (!rule) continue; // a `{name}Key` sub-group, not a rule itself
          // A consumer's rule that throws loses its match, not the event.
          try {
            return String(rule.replace(text, groups[`${name}Key`]));
          } catch {
            return SCRUB_ERROR;
          }
        }
        return match;
      });

      return swept.length > maxString ? `${swept.slice(0, maxString)}…[truncated]` : swept;
    } catch {
      return SCRUB_ERROR;
    }
  }

  /** Scrub one value; anything that throws becomes `[scrub-error]`, never the raw value. */
  function scrubValue(value: unknown, key = '', depth = 0): unknown {
    try {
      return scrubAny(value, key, depth);
    } catch {
      return SCRUB_ERROR;
    }
  }

  function scrubAny(value: unknown, key: string, depth: number): unknown {
    if (value === null || value === undefined) return value;
    if (depth > maxDepth) return '[depth-limit]';

    // Booleans carry no PII no matter what the key is called, and
    // redacting them destroys a debugging signal while implying an
    // address was scrubbed. `emailVerified: true` is not an email.
    if (typeof value === 'boolean') return value;

    if (typeof value === 'number' && AI_TOKEN_COUNT.test(key)) return value;

    if (keys.secret.test(key)) return '[redacted]';
    if (keys.identifier.test(key.replace(CAMEL_UID, '$1_uid'))) return '[user:redacted]';
    if (keys.code.test(key)) return '[code:redacted]';
    // A count of emails is not an address. Any other number might be a
    // code: `emailCode: 482913` signs somebody in.
    if (keys.email.test(key)) {
      return typeof value === 'number' && EMAIL_COUNT.test(key) ? value : '[email:redacted]';
    }

    if (typeof value === 'string') return redactString(value);
    if (typeof value === 'number') return value;

    // Bytes are not text to sweep: a Buffer walked as an object becomes
    // `{"0":97,"1":64,…}`, which decodes straight back to the payload.
    const bytes = binaryLength(value);
    if (bytes !== undefined) return `[binary:${bytes} bytes]`;

    // `instanceof` alone is unreliable across realms (RN bridges,
    // Electron contexts, vm), so check the internal tag too — a missed
    // Error silently becomes `{}`.
    const tag = Object.prototype.toString.call(value);

    // Errors must be unwrapped explicitly: `message` and `stack` are
    // NON-ENUMERABLE, so the generic object branch below would run
    // Object.entries() over them, get [], and reduce the whole error to
    // `{}` — discarding the root cause the triage exists to surface.
    if (tag === '[object Error]' || value instanceof Error) {
      const err = value as Error;
      return {
        name: err.name,
        message: redactString(err.message ?? ''),
        stack: redactString(err.stack ?? ''),
      };
    }

    // Dates are likewise entry-less. toISOString() throws RangeError on
    // an invalid date, so guard rather than let beforeSend blow up.
    if (tag === '[object Date]') {
      const t = (value as Date).getTime();
      return Number.isNaN(t) ? '[invalid-date]' : (value as Date).toISOString();
    }

    if (Array.isArray(value)) {
      return value.map((item) => scrubValue(item, key, depth + 1));
    }

    if (typeof value === 'object') {
      const out: Record<string, unknown> = {};
      // Keys are swept too — a map keyed by email ships its keys. Two keys
      // that redact alike get `#2`, `#3`… rather than overwrite each other.
      const nextSuffix = new Map<string, number>();
      for (const k of Object.keys(value)) {
        let v: unknown;
        try {
          v = (value as Record<string, unknown>)[k]; // a getter may throw
        } catch {
          v = SCRUB_ERROR;
        }
        let outKey = redactString(k);
        if (hasOwn(out, outKey)) {
          let n = nextSuffix.get(outKey) ?? 2;
          while (hasOwn(out, `${outKey}#${n}`)) n++;
          nextSuffix.set(outKey, n + 1);
          outKey = `${outKey}#${n}`;
        }
        out[outKey] = scrubValue(v, k, depth + 1);
      }
      return out;
    }

    // Functions, symbols, bigints — not serializable telemetry.
    return undefined;
  }

  /**
   * The `[[key, value]]` form of `query_string`: each value is judged by
   * its own key, as it would be in an object.
   */
  function scrubQueryPairs(pairs: unknown[]): unknown[] {
    return pairs.map((pair) =>
      Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string'
        ? [redactString(pair[0]), scrubValue(pair[1], pair[0], 1)]
        : scrubValue(pair, 'query_string', 1),
    );
  }

  /** A free-text field: swept if it is a string, scrubbed as a value if it is anything else. */
  const scrubText = (value: unknown, key: string) =>
    typeof value === 'string' ? redactString(value) : scrubValue(value, key);

  function scrubRequest(req: unknown): unknown {
    if (!isRecord(req)) return scrubValue(req, 'request');
    if (req.url !== undefined) req.url = scrubText(req.url, 'url');
    if (typeof req.query_string === 'string') req.query_string = redactString(req.query_string);
    else if (Array.isArray(req.query_string)) req.query_string = scrubQueryPairs(req.query_string);
    else if (req.query_string) req.query_string = scrubValue(req.query_string, 'query_string');
    if (req.headers) req.headers = scrubValue(req.headers, 'headers');
    if (req.cookies) req.cookies = '[redacted]';
    if ('data' in req && req.data !== undefined) {
      req.data = dropRequestBody ? '[body-dropped]' : scrubValue(req.data, 'data');
    }
    return req;
  }

  function scrubException(exception: unknown): unknown {
    if (!isRecord(exception)) return scrubValue(exception, 'exception');
    const values = exception.values;
    if (values === undefined) return exception;
    if (!Array.isArray(values)) {
      exception.values = scrubValue(values, 'values');
      return exception;
    }
    for (let i = 0; i < values.length; i++) {
      const ex: unknown = values[i];
      if (!isRecord(ex)) {
        values[i] = scrubValue(ex, 'exception');
        continue;
      }
      if (ex.value !== undefined) ex.value = scrubText(ex.value, 'value');
      const frames = isRecord(ex.stacktrace) ? ex.stacktrace.frames : undefined;
      if (!Array.isArray(frames)) continue;
      for (const frame of frames) {
        if (!isRecord(frame)) continue;
        for (const field of ['filename', 'abs_path', 'module']) {
          if (frame[field] !== undefined) frame[field] = scrubText(frame[field], field);
        }
        if (frame.vars !== undefined) frame.vars = scrubValue(frame.vars, 'vars');
      }
    }
    return exception;
  }

  function scrubBreadcrumbs(crumbs: unknown): unknown {
    if (!Array.isArray(crumbs)) return scrubValue(crumbs, 'breadcrumbs');
    for (let i = 0; i < crumbs.length; i++) {
      const crumb: unknown = crumbs[i];
      if (!isRecord(crumb)) {
        crumbs[i] = scrubValue(crumb, 'breadcrumb');
        continue;
      }
      if (crumb.message !== undefined) crumb.message = scrubText(crumb.message, 'message');
      if (crumb.data) crumb.data = scrubValue(crumb.data, 'data');
    }
    return crumbs;
  }

  function scrubLogentry(log: unknown): unknown {
    if (!isRecord(log)) return scrubValue(log, 'logentry');
    if (log.message !== undefined) log.message = scrubText(log.message, 'message');
    if (log.params !== undefined) log.params = scrubValue(log.params, 'params');
    return log;
  }

  /**
   * The attributes of a span. They have names of their own for who the
   * visitor is and what they sent, on top of the ones `keys` knows.
   */
  function scrubAttributes(attributes: unknown): unknown {
    if (!isRecord(attributes)) return scrubValue(attributes, 'data');
    const known: Record<string, unknown> = {};
    for (const name of Object.keys(attributes)) {
      const value = attributes[name];
      if (value === null || value === undefined || typeof value === 'boolean') known[name] = value;
      else if (SPAN_USER.test(name)) known[name] = '[user:redacted]';
      else if (dropRequestBody && SPAN_BODY.test(name)) known[name] = '[body-dropped]';
      else known[name] = value;
    }
    // A key `keys` knows wins: `user.email` ends up `[email:redacted]`.
    return scrubValue(known, 'data');
  }

  function scrubLinks(links: unknown): unknown {
    if (!Array.isArray(links)) return scrubValue(links, 'links');
    return links.map((link: unknown) =>
      isRecord(link) && link.attributes !== undefined
        ? { ...link, attributes: scrubAttributes(link.attributes) }
        : scrubValue(link, 'links', 1),
    );
  }

  /** What to do with each field of a span, and what to leave in it when that fails. */
  const spanFields: Array<[field: string, scrub: (value: unknown) => unknown, blank: unknown]> = [
    ['description', (v) => scrubText(v, 'description'), SCRUB_ERROR],
    ['name', (v) => scrubText(v, 'name'), SCRUB_ERROR],
    ['op', (v) => scrubText(v, 'op'), SCRUB_ERROR],
    ['status', (v) => scrubText(v, 'status'), SCRUB_ERROR],
    ['data', scrubAttributes, {}],
    ['attributes', scrubAttributes, {}],
    ['links', scrubLinks, []],
  ];

  function scrubSentrySpan<T extends ScrubbableSpan>(span: T): T {
    if (!isRecord(span)) return span;
    const clean: Record<string, unknown> = {};
    for (const [field, scrub, blank] of spanFields) {
      try {
        const value = (span as Record<string, unknown>)[field];
        if (value !== undefined && value !== null) clean[field] = scrub(value);
      } catch {
        clean[field] = blank;
      }
    }
    try {
      return Object.assign(span, clean);
    } catch {
      // A frozen span, or a field with only a getter: the caller sends
      // what is returned, so return a copy with the clean fields instead.
      return { ...ownFields(span, spanFields.map(([field]) => field)), ...clean } as unknown as T;
    }
  }

  /** `contexts`, with the root span's attributes in `trace` scrubbed as attributes. */
  function scrubContexts(contexts: unknown): unknown {
    const trace = isRecord(contexts) ? contexts.trace : undefined;
    if (!isRecord(contexts) || !isRecord(trace)) return scrubValue(contexts, 'contexts');
    const scrubbed: Record<string, unknown> = { ...trace };
    if (trace.data !== undefined) scrubbed.data = scrubAttributes(trace.data);
    if (trace.links !== undefined) scrubbed.links = scrubLinks(trace.links);
    return scrubValue({ ...contexts, trace: scrubbed }, 'contexts');
  }

  /**
   * Each part of the event is walked on its own. A part that throws —
   * a getter, a frozen object, a shape no SDK sends — is replaced with
   * `[scrub-error]` rather than shipped raw, and the rest still runs.
   */
  function scrubSentryEvent<T extends ScrubbableEvent>(event: T): T {
    if (!isRecord(event)) return event;
    const fields = event as Record<string, unknown>;

    // Every field of `ScrubbableEvent` needs an entry here, and the
    // `Record` type makes a missing one a compile error. A field the
    // interface does not list is sent to Sentry as it came, so add it
    // there first.
    const parts: Record<keyof ScrubbableEvent, (value: unknown) => unknown> = {
      message: (v) => scrubText(v, 'message'),
      transaction: (v) => scrubText(v, 'transaction'),
      logentry: scrubLogentry,
      tags: (v) => scrubValue(v, 'tags'),
      request: scrubRequest,
      exception: scrubException,
      breadcrumbs: scrubBreadcrumbs,
      extra: (v) => scrubValue(v, 'extra'),
      // Anything attached via Sentry.setContext(). The SDK's own auto
      // contexts (os/runtime/trace) pass through untouched — no key
      // matches and hex ids don't trip the sweep. `trace.data` is the
      // exception: it holds the root span's attributes.
      contexts: scrubContexts,
      spans: (spans) =>
        Array.isArray(spans)
          ? spans.map((span: unknown) => (isRecord(span) ? scrubSentrySpan(span) : scrubValue(span, 'span')))
          : scrubValue(spans, 'spans'),
      // `user` is kept, but narrowed to the pseudonymous id you set on
      // purpose. The SDK attaches the visitor's address and email itself
      // unless told not to (`dataCollection: { userInfo: false }` on SDK
      // 11, `sendDefaultPii: false` before); this is the backstop.
      user: (user) => {
        const id = isRecord(user) ? user.id : undefined;
        return typeof id === 'string' || typeof id === 'number' ? { id } : {};
      },
    };

    for (const [field, scrub] of Object.entries(parts)) {
      try {
        const value = fields[field];
        if (value === undefined || value === null || value === '') continue;
        fields[field] = scrub(value);
      } catch {
        try {
          fields[field] = SCRUB_ERROR;
        } catch {
          // A frozen event: nothing more can be done from here.
        }
      }
    }

    return event;
  }

  return {
    redactString,
    scrubSentryEvent,
    scrubSentrySpan,
    scrubValue: (value: unknown, key = '') => scrubValue(value, key, 0),
  };
}

const defaultScrubber = createScrubber();

/** Sweep a free-text string using the default configuration. */
export const redactString = defaultScrubber.redactString;
/** Scrub a Sentry event using the default configuration. */
export const scrubSentryEvent = defaultScrubber.scrubSentryEvent;
/** Scrub one span using the default configuration. */
export const scrubSentrySpan = defaultScrubber.scrubSentrySpan;
