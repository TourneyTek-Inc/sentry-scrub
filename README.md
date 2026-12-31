# @tourneytek/sentry-scrub

[![CI](https://github.com/TourneyTek-Inc/sentry-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/TourneyTek-Inc/sentry-scrub/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@tourneytek/sentry-scrub.svg)](https://www.npmjs.com/package/@tourneytek/sentry-scrub)
[![types](https://img.shields.io/badge/types-included-3178C6.svg)](https://www.typescriptlang.org/)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Strip PII and secrets out of Sentry events **before they leave the process**.

Zero dependencies. No Sentry SDK dependency — works with `@sentry/nextjs`, `@sentry/react-native`, `@sentry/electron`, `@sentry/node`, or anything else with a `beforeSend` hook.

```bash
npm install @tourneytek/sentry-scrub
```

```ts
import * as Sentry from '@sentry/nextjs';
import { scrubSentryEvent } from '@tourneytek/sentry-scrub';

Sentry.init({
  dsn: process.env.SENTRY_DSN,
  beforeSend(event) {
    try {
      return scrubSentryEvent(event);
    } catch {
      return null; // never let a scrubber failure ship an unscrubbed event
    }
  },
});
```

That's the whole integration. It redacts emails, JWTs, bearer tokens, provider API keys, webhook signing secrets, passwords in connection addresses and `key=value` secrets (JSON, `util.inspect` and percent-encoded forms included) out of the message and `logentry`, exception values and their stack frames' file names and local variables, the transaction name and its spans, tags, URLs and query strings, headers (client-IP headers included), breadcrumbs, `extra` and contexts; replaces binary data with its length; drops cookies and request bodies; and narrows `user` down to the id you set on purpose. The source lines Sentry attaches to a stack frame are not swept.

## Tracing

If you send traces, spans need a hook as well. Which one depends on how your SDK sends them:

| Hook | Receives | Pass it |
| --- | --- | --- |
| `beforeSend` | errors and messages | `scrubSentryEvent` |
| `beforeSendTransaction` | a transaction with its spans (SDK 10 and earlier, or `traceLifecycle: 'static'`) | `scrubSentryEvent` |
| `beforeSendSpan` | in SDK 11, every span on its own (`traceLifecycle: 'stream'`, the default) | `scrubSentrySpan` |
| `beforeSendSpan` | in SDK 11 with `traceLifecycle: 'static'`, spans in a transaction and spans sent alone, such as the browser's interaction spans | `withStaticSpan(scrubSentrySpan)` |
| `beforeSendSpan` | in SDK 10 and earlier, the same as the row above | `scrubSentrySpan` |

```ts
import * as Sentry from '@sentry/nextjs';
import { scrubSentryEvent, scrubSentrySpan } from '@tourneytek/sentry-scrub';

Sentry.init({
  dsn: process.env.SENTRY_DSN,
  tracesSampleRate: 0.1,
  traceLifecycle: 'static',
  beforeSend: (event) => scrubSentryEvent(event),
  beforeSendTransaction: (event) => scrubSentryEvent(event),
  beforeSendSpan: Sentry.withStaticSpan(scrubSentrySpan),
});
```

In static mode SDK 11 ignores a `beforeSendSpan` that is not wrapped in `withStaticSpan`, with only a console warning. Setting both hooks is safe: scrubbing a span twice changes nothing.

`scrubSentrySpan` never throws and never returns null, because the SDK sends the *original* span when that hook does either. What it cannot scrub, it blanks. On top of everything an event gets, it redacts who the visitor is (`user.id`, `user.name` and every other `user.*` attribute) and their address (`client.address`, `network.peer.address`, `net.peer.ip`, `http.client_ip`), and drops the request body.

## Why not just hash the identifiers?

A common approach is to hash PII so the same user can still be correlated across events. This library **redacts instead**, deliberately.

A truncated hash of an email is brute-forceable against a candidate list — if you suspect an address is in your user base, you can confirm it with a single hash. Your error tracker is a third party, so nothing reversible goes over the wire. Correlate users with Sentry's own `setUser({ id })`, which is an explicit, auditable choice rather than a side effect of whatever happened to land in a string.

If you want hashing for *local* log files, that's a reasonable tradeoff — it just isn't this library's job.

## The design decisions that matter

**One regex, one pass — not a chain of `.replace()` calls.** Both alternatives are broken, and the tests here exist because both were shipped first:

1. *Sequential replaces rescan their own output.* `[token:redacted]` got re-matched by the `key=value` rule and mangled into `[token=[redacted]`.
2. *Neither ordering is safe.* Running `key=value` first turns `Authorization: Bearer abc123` into `Authorization=[redacted] abc123` — the value pattern stops at the space, so **the token itself survives**. Running the token patterns first hits problem 1.

A single pass consumes each match exactly once and never rescans, so rule order only decides which rule wins on overlap — never correctness.

**Redact first, truncate second.** The reverse order leaks. A secret straddling the truncation boundary gets sliced into a fragment that no longer matches its pattern and sails through in the clear. Truncating a 1960-character string followed by a JWT left a real, decodable header and claims in the payload.

**Redact on the key before looking at the value.** An auth header's value is opaque bytes — there is no pattern to match. If the key says `Authorization`, the value is gone regardless of what it looks like.

**The same secret has many spellings.** `token=x` is also `"token":"x"`, `\"token\":\"x\"`, `user[token]=x`, `token%3Dx` inside a link and `token%253Dx` inside a link in a link. Every `key=value` rule is built from one shared description of a pair, so a rule cannot know one spelling and miss another. The encoding of the separator decides where a value ends: in `next=%3Ftoken%3Dabc%26step%3D2` the `%26` starts the next parameter, while in `password=a%26b` it is part of the password.

**Free text needs its own rules.** Key-based redaction only sees *structured* keys (`{ uid: '…' }`). A live probe against a real Sentry project caught `uid=FIREBASEUID12345` interpolated into an error message shipping in the clear — hence the `key=value` sweeps over message and stack strings too.

**Never throws.** A scrubber that throws inside `beforeSend` drops the event and blinds your triage — the exact failure it exists to prevent. Errors and Dates are unwrapped explicitly (their fields are non-enumerable, so the naive object walk reduces a whole `Error` to `{}`), invalid Dates are guarded, and depth is capped.

**Booleans are never redacted.** `/email/i` is a substring match, so `emailVerified: true` became `'[email:redacted]'` — destroying a debugging signal while implying an address had been scrubbed. A boolean carries no PII no matter what the key is called. For the same reason a count of emails (`emailCount: 5`) is kept, though any other number under an `email` key could be a sign-in code and is not, and in free text an unquoted `true`, `false`, `null` or `undefined` after a secret key (`"refresh_token":null`) is left alone.

**The sweep runs in linear time.** It runs over every string in an event, including ones an attacker controls (a User-Agent, a URL), before truncation. A rule that can rescan the rest of the input from every start position turns one long header into seconds of blocked event loop — 40,000 characters of `a.` took 0.8 s against the unbounded email rule in 1.0. So every rule is written to try each run of characters from one start: the email rule is bounded (64-character local part, 253-character domain), the JWT rule starts only at the beginning of a base64url run, and a secret key's prefix cannot cross a `-`. A quoted or bracketed value always matches once it has started, because its closing quote or bracket is optional: an unclosed one is redacted to the end of its line or list, never given up and scanned again. `src/__tests__/linear.test.ts` holds each rule to that on 40,000-character adversarial inputs.

## Request bodies are dropped, not scrubbed

```ts
scrubSentryEvent({ request: { data: { customer: 'cus_123' } } });
// → request.data === '[body-dropped]'
```

Webhook routes verify signatures against the **raw** request body, so those bodies are attacker-visible signing payloads containing full customer objects. There is no scrubber worth trusting to catch every field of a provider payload you don't control. Opt out with `dropRequestBody: false` if your bodies are yours.

## Adding your own rules

The defaults are deliberately generic. Anything specific to your domain — a join code, a player id, an internal ticket format — is yours to add:

```ts
import { createScrubber, defaultKeys, defaultRules, keyValueRule } from '@tourneytek/sentry-scrub';

const scrubber = createScrubber({
  // Object keys (`{ player_id: '…' }`). A pattern you give replaces the
  // default for that class, so build on the default to keep what it catches.
  keys: {
    identifier: new RegExp(`${defaultKeys.identifier.source}|player[_-]?id`, 'i'),
    code: new RegExp(`${defaultKeys.code.source}|join[_-]?code|tournament[_-]?code`, 'i'),
  },
  // The same names written inside text (`player_id=…`). Name each one in
  // both places: `keys` never reads text, and a rule never sees which key a
  // value sits under.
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

scrubber.redactString('join_code=9F2K1 expired');
// → 'join_code=[code:redacted] expired'
```

`keyValueRule` matches key spellings loosely — `api_key`, `api-key`, `api key` and `apikey` all hit — and after a `prefix_` (`old_join_code=…`). Keys and values may be quoted, as `JSON.stringify` and `util.inspect` write them; the quotes are kept, so `{"join_code":"9F2K1"}` becomes `{"join_code":"[code:redacted]"}` and stays valid JSON. Bracketed keys (`filter[join_code]=…`) and percent-encoded pairs (`join_code%3D9F2K1`) match too. `minValueLength` guards against shredding ordinary prose: `uid=abc` is left alone because a three-character value isn't an identifier.

Rules are combined with **named** capture groups, so adding one can't silently shift another rule's arguments. Invalid or duplicate rule names throw at construction rather than producing a quietly broken regex. All rules are compiled into one regex with the `g` and `i` flags, whatever you wrote: a rule is always global and case-insensitive. A rule's `replace` that throws turns its match into `[scrub-error]`.

## What's redacted by default

| Input | Output |
| --- | --- |
| `someone@example.com` | `[email:redacted]` |
| `eyJhbGci….eyJzdWIi….SflKxw…` (JWT) | `[token:redacted]` |
| `Bearer abc123.def-456` | `Bearer [token:redacted]` |
| `sk_live_…`, `pk_…`, `rk_…`, `whsec_…`, `sk-proj-…`, `ghp_…`, `xoxb-…`, `AKIA…` | `[key:redacted]` |
| `someone%40example.com` | `[email:redacted]` |
| `auth_token=abc123xyz`, `client_secret=…`, `refreshToken: …` | `auth_token=[redacted]` |
| `{"password":"hunter 2"}`, `{ password: 'hunter2' }` | `{"password":"[redacted]"}`, `{ password: '[redacted]' }` |
| `{"token":["abc123xyz"]}`, `{ secret: { … } }` | `{"token":[redacted]}` |
| `next=%2Freset%3Ftoken%3Dabc123xyz%26step%3D2` | `next=%2Freset%3Ftoken%3D[redacted]%26step%3D2` |
| `cookie: sid=abc; theme=dark`, `stripe-signature: t=1,v1=…` | `cookie=[redacted]` |
| `x-forwarded-for: 203.0.113.7, 10.0.0.1`, `client_ip=…` | `x-forwarded-for=[redacted]` |
| `postgres://admin:hunter2@db:5432/app` | `postgres://[redacted]@db:5432/app` |
| `uid=FIREBASEUID12345`, `firebase_uid=…`, `firebaseUid=…` | `uid=[user:redacted]` |
| `invite_code=AB12CD` | `invite_code=[code:redacted]` |
| a Buffer, TypedArray or ArrayBuffer, or the `{"0":104,"1":105,…}` the SDK makes of one | `[binary:<n> bytes]` |

Structured keys matching `token`, `secret`, `password` (not `passwordPolicy`), `authorization`, `api_key`, `signature`, `cookie` (not `cookieConsent`) or a visitor's address (`x-forwarded-for`, `x-real-ip`, `cf-connecting-ip`, `true-client-ip`, `forwarded`, `client.address`, `remote_addr`, `ip_address`) are redacted by key. Identifier keys (`uid` and `firebaseUid`, `user_id`, `account_id`, `customer_id`, `member_id`) become `[user:redacted]`; `invite` (not `inviterName`), `access_code` and `referral_code` keys become `[code:redacted]`; `email` keys become `[email:redacted]`. Object keys are swept like any other string, so a map keyed by email address ships `[email:redacted]`, `[email:redacted]#2`, …. AI token counts (`gen_ai.usage.input_tokens`) are kept when they are numbers, and so is a count inside text (`max_tokens=4096`).

## API

| Export | Purpose |
| --- | --- |
| `scrubSentryEvent(event)` | Scrub an event in place with the defaults. Drop-in for `beforeSend`. |
| `scrubSentrySpan(span)` | Scrub one span with the defaults. For `beforeSendSpan`; see [Tracing](#tracing). |
| `redactString(text)` | Sweep a single string. |
| `createScrubber(options)` | Build a configured scrubber — `{ redactString, scrubSentryEvent, scrubSentrySpan, scrubValue }`. |
| `keyValueRule(config)` | Build a `key=value` sweep rule. |
| `buildSweepRegex(rules)` | Compile rules into the one regex `redactString` uses. Forces the `gi` flags; throws on an invalid or duplicate rule name. |
| `defaultRules`, `defaultKeys` | The built-in rule set and key patterns, for composing. |

| Type | Purpose |
| --- | --- |
| `ScrubOptions` | The options `createScrubber` takes. |
| `Scrubber` | What `createScrubber` returns. |
| `KeyPatterns` | The four key classes: `secret`, `identifier`, `code`, `email`. |
| `SweepRule` | A value-sweep rule: `name`, `pattern`, `replace`. |
| `ScrubbableEvent`, `ScrubbableSpan` | The parts of a Sentry event or span the scrubber reads, typed without an SDK dependency. |

Options: `keys`, `rules`, `maxDepth` (default 8), `maxStringLength` (default 2000), `dropRequestBody` (default true).

Anything the scrubber cannot walk — a getter that throws, a shape no SDK sends — becomes `[scrub-error]`, never the raw value.

## Caveats

This is defense in depth, not a compliance guarantee. It catches the shapes it knows about — it cannot know that `{ note: 'call Bob on 555-0123' }` is personal data. Turn off what the SDK collects by itself (`dataCollection: { userInfo: false }` on SDK 11, `sendDefaultPii: false` on older versions), keep secrets out of error messages, and treat this as the backstop rather than the strategy.

## License

MIT © [TourneyTek, Inc.](https://www.pokerhawk.io)
