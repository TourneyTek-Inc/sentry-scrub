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

export const defaultKeys: KeyPatterns = {
  // The client-IP headers a proxy adds (`x-forwarded-for`, `x-real-ip`,
  // `cf-connecting-ip`, `true-client-ip`, `x-vercel-proxied-for`,
  // `forwarded`) carry the user's address.
  secret:
    /(?:token|secret|password(?![_-]?policy)|authorization|api[_-]?key|signature|cookie(?![_-]?consent)|forwarded[_-]?for|real[_-]?ip|client[_-]?ip|connecting[_-]?ip|proxied[_-]?for|^forwarded$)/i,
  identifier: /(?:\buid\b|user[_-]?id|account[_-]?id|customer[_-]?id|member[_-]?id)/i,
  code: /(?:invite(?!r[_-]?name)|access[_-]?code|referral[_-]?code)/i,
  email: /email/i,
};

export interface ScrubOptions {
  /**
   * Key-name patterns. Provide any subset; unspecified keys fall back to
   * {@link defaultKeys}.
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
      /** `vars` holds a frame's local variables (`includeLocalVariables`). */
      stacktrace?: { frames?: Array<{ vars?: unknown }> };
    }>;
  };
  breadcrumbs?: Array<{ message?: unknown; data?: unknown }>;
  extra?: unknown;
  contexts?: unknown;
  user?: Record<string, unknown>;
}

export interface Scrubber {
  /** Sweep a free-text string (a message, a stack frame, a URL) for leaks. */
  redactString: (value: string) => string;
  /** Scrub a Sentry event in place and return it. Safe for `beforeSend`. */
  scrubSentryEvent: <T extends ScrubbableEvent>(event: T) => T;
  /** Scrub an arbitrary value, using `key` as the first and strongest signal. */
  scrubValue: (value: unknown, key?: string) => unknown;
}

/** What a value that could not be scrubbed becomes — never the raw value. */
const SCRUB_ERROR = '[scrub-error]';

const hasOwn = (obj: object, key: string) => Object.prototype.hasOwnProperty.call(obj, key);

/**
 * The byte length of a binary value — a Buffer, TypedArray, DataView or
 * ArrayBuffer, or the `{ type: 'Buffer', data: [...] }` shape a Buffer
 * takes once serialised — or `undefined` for anything else.
 */
function binaryLength(value: unknown): number | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  if (ArrayBuffer.isView(value)) return value.byteLength;
  const tag = Object.prototype.toString.call(value);
  if (tag === '[object ArrayBuffer]' || tag === '[object SharedArrayBuffer]') {
    return (value as ArrayBuffer).byteLength;
  }
  const shaped = value as { type?: unknown; data?: unknown };
  if (shaped.type === 'Buffer' && Array.isArray(shaped.data)) return shaped.data.length;
  return undefined;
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

    if (keys.secret.test(key)) return '[redacted]';
    if (keys.identifier.test(key)) return '[user:redacted]';
    if (keys.code.test(key)) return '[code:redacted]';
    // A number under an email key is a count (`emailCount: 5`), never an
    // address. Codes stay redacted: an invite code can be all digits.
    if (keys.email.test(key)) return typeof value === 'number' ? value : '[email:redacted]';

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
        if (isRecord(frame) && frame.vars !== undefined) frame.vars = scrubValue(frame.vars, 'vars');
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
   * Each part of the event is walked on its own. A part that throws —
   * a getter, a frozen object, a shape no SDK sends — is replaced with
   * `[scrub-error]` rather than shipped raw, and the rest still runs.
   */
  function scrubSentryEvent<T extends ScrubbableEvent>(event: T): T {
    if (!isRecord(event)) return event;
    const fields = event as Record<string, unknown>;

    const parts: Array<[field: string, scrub: (value: unknown) => unknown]> = [
      ['message', (v) => scrubText(v, 'message')],
      ['transaction', (v) => scrubText(v, 'transaction')],
      ['logentry', scrubLogentry],
      ['tags', (v) => scrubValue(v, 'tags')],
      ['request', scrubRequest],
      ['exception', scrubException],
      ['breadcrumbs', scrubBreadcrumbs],
      ['extra', (v) => scrubValue(v, 'extra')],
      // Anything attached via Sentry.setContext(). The SDK's own auto
      // contexts (os/runtime/trace) pass through untouched — no key
      // matches and hex ids don't trip the sweep.
      ['contexts', (v) => scrubValue(v, 'contexts')],
      // `user` is kept, but narrowed to the pseudonymous id you set on
      // purpose. Sentry auto-attaches ip_address/email when
      // sendDefaultPii is on; this is the backstop if that ever flips.
      [
        'user',
        (user) => {
          const id = isRecord(user) ? user.id : undefined;
          return typeof id === 'string' || typeof id === 'number' ? { id } : {};
        },
      ],
    ];

    for (const [field, scrub] of parts) {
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
    scrubValue: (value: unknown, key = '') => scrubValue(value, key, 0),
  };
}

const defaultScrubber = createScrubber();

/** Sweep a free-text string using the default configuration. */
export const redactString = defaultScrubber.redactString;
/** Scrub a Sentry event using the default configuration. */
export const scrubSentryEvent = defaultScrubber.scrubSentryEvent;
