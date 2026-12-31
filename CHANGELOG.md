# Changelog

All notable changes to this project are documented here. This project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.2.0 — 2026-12-31

Fixes findings 1 to 14, 16 and 17 of
[#15](https://github.com/TourneyTek-Inc/sentry-scrub/issues/15). No public
API was removed or renamed, and every default rule keeps its name and place.

### Added

- `scrubSentrySpan`, for `beforeSendSpan`, and the same method on what
  `createScrubber` returns. The README's Tracing section says which Sentry
  hook takes which function.
- A default rule named `connectionPassword`. If you pick rules out of
  `defaultRules` by name, add this one.

### Changed

- `scrubSentryEvent` also scrubs a transaction's `spans`.
- A number under an `email` key is kept only when the key names a count
  (`emailCount`).

## 1.1.0 — 2026-12-15

Fixes every finding of the November 2026 review
([#9](https://github.com/TourneyTek-Inc/sentry-scrub/issues/9)) except
#16–#18 and #20–#23, which wait for the next one. Four of them let
passwords, OAuth secrets and email addresses through to Sentry. No public
API was removed or renamed.

### Fixed

- **Prefixed secret keys** (`client_secret=`, `refresh_token=`,
  `new_password=`, `refreshToken=`) and prefixed identifier and code keys
  (`firebase_uid=`) are redacted in free text (#1).
- **Quoted keys and values** — `JSON.stringify` (`{"password":"…"}`), JSON
  inside a JSON string, and `util.inspect` (`{ password: '…' }`) — are
  redacted, and keep their quotes so JSON stays valid (#2).
- **The whole event is walked:** tags, `transaction`, `logentry.message`
  and `.params`, and every stack frame's local `vars`; the `[[key, value]]`
  query string judges each value by its own key; client-IP headers
  (`x-forwarded-for`, `x-real-ip`, `cf-connecting-ip`, `true-client-ip`,
  `forwarded`) are redacted by key (#3).
- **Percent-encoded emails** (`someone%40example.com`) are redacted (#4).
- **The sweep runs in linear time.** 40,000 characters of `a.` took 0.8 s
  in 1.0.0; each rule is now bounded or tried once per run of characters
  (#5).
- **Binary values** (Buffer, TypedArray, DataView, ArrayBuffer, and the
  serialised `{ type: 'Buffer', data }` shape) become `[binary:<n> bytes]`
  instead of a decodable byte map (#6).
- **Releases publish from a GitHub-hosted runner**, from tags only, with
  the npm version checked without fetching anything (#7, #14).
- **Types resolve for CommonJS consumers** under `node16`: the `exports`
  map points `require` at `index.d.cts` (#8).
- **It never throws.** A getter that throws, a hostile Proxy, a
  consumer rule that throws, a frozen event or a shape no SDK sends
  becomes `[scrub-error]` for that part, never the raw value (#9).
- **Object keys are swept**, so a map keyed by email address no longer
  ships its keys; keys that redact alike get `#2`, `#3` (#10).
- `passwordPolicy`, `cookieConsent`, `inviterName` and a numeric
  `emailCount` are no longer redacted by key; every key redacted before
  still is (#11).

### Changed

- In free text, an unquoted `true`, `false`, `null` or `undefined` after a
  secret key is left alone (`"refresh_token":null`).
- A JWT is matched at the start of a run of base64url characters, so one
  glued straight after a `-` is no longer matched (that start is what made
  the rule quadratic).
- An email local part is matched up to 64 characters (RFC 5321); quoted
  secrets are redacted whole up to 512 characters, past which the first
  word is.
- CI tests Node 18, 20, 22 and 24 with permissions, a timeout and a
  concurrency group (#13). Development uses vitest 5, which needs Node
  22.12+ to run the tests; the package still supports Node 18+ (#12).
- Dependabot watches npm and GitHub Actions (#12). The README documents
  `buildSweepRegex`, the exported types and the forced `gi` flags (#15).

## 1.0.0

Stable release. **No functional change from the previous version** — this
promotes the package out of `0.x` to declare the public API settled and
supported under Semantic Versioning.

The `0.x` range signalled that the API might still shift. It won't: this
package is consumed in production by the Poker Hawk platform and its surface
has been stable since extraction. Breaking changes from here require a major
bump.

### Changed

- Release workflow no longer sets `registry-url` on `actions/setup-node`,
  which was suppressing OIDC trusted publishing. Publishes again carry a
  provenance attestation.

## 0.1.0

Initial release. Extracted from the Poker Hawk platform, where it scrubs
Sentry events across web, mobile, desktop and TV surfaces.

### Added

- `scrubSentryEvent` — drop-in `beforeSend` scrubber: redacts messages,
  exceptions, breadcrumbs, headers, URLs and contexts; drops cookies and
  request bodies; narrows `user` to its id.
- `redactString` — single-pass sweep over free text.
- `createScrubber` — configurable key patterns, rules, depth and
  truncation limits.
- `keyValueRule` — build domain-specific `key=value` rules with loose key
  spelling and a minimum value length.
