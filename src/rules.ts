/**
 * Value-level sweep rules.
 *
 * Every rule is compiled into ONE combined regex applied in a SINGLE
 * pass — never a chain of `.replace()` calls. Two reasons, both of which
 * were found the hard way:
 *
 *   1. Sequential replaces rescan their own output. `[token:redacted]`
 *      got re-matched by the key=value rule and mangled into
 *      `[token=[redacted]`.
 *   2. Neither ordering is safe. Running key=value first turns
 *      `Authorization: Bearer abc123` into `Authorization=[redacted]
 *      abc123` — the value pattern stops at the space, so the token
 *      itself survives. Running the token patterns first hits problem 1.
 *
 * A single pass consumes each match exactly once and never rescans, so
 * rule order only decides which rule wins on overlap, never correctness.
 * Order is most-specific-first: the key=value branches lead because they
 * must swallow an optional `Bearer ` prefix along with the value.
 *
 * Rules are combined with NAMED capture groups rather than positional
 * ones. The positional version worked, but the group index of each rule
 * depended on how many groups every earlier rule declared — so adding a
 * rule silently shifted the callback's arguments. Named groups make a
 * user-supplied rule impossible to get wrong that way.
 */

export interface SweepRule {
  /**
   * Unique identifier, and the capture-group name. Must be a valid JS
   * identifier: letters and digits only, starting with a letter.
   */
  name: string;
  /**
   * Regex source. Use `(?<{name}Key>…)` for the key portion of a
   * key=value rule and it will be passed to `replace` — see
   * {@link keyValueRule}, which builds this for you.
   *
   * Prefer non-capturing groups `(?:…)` for everything else.
   */
  pattern: string;
  /** Returns the replacement text. `key` is the `{name}Key` group, if any. */
  replace: (match: string, key?: string) => string;
}

/** Escape a literal for embedding in a regex. */
const escape = (literal: string) => literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * A quoted value longer than this is not redacted as one piece; past it,
 * only its first word is. The bound keeps the sweep linear (see README,
 * "The sweep runs in linear time").
 */
const MAX_QUOTED = 512;

/**
 * An optional `prefix_` on a key, so `client_secret=`, `refresh_token=`
 * and `firebase_uid=` reach their key: `_` is a word character, so the
 * leading `\b` never fires between it and the key. Anchored on `_` rather
 * than a free `[\w-]*`, which would also turn `fluid=` into a `uid`.
 */
const SNAKE_PREFIX = String.raw`(?:[A-Za-z0-9]*_)*`;

/**
 * The key's own closing quote, then the separator: `"password":`,
 * `'password' :`, `\"password\":` (JSON inside a JSON string) and the
 * bare `password=` / `password: ` all qualify.
 */
const SEPARATOR = String.raw`(?:\\?["'])?\s*[:=]\s*`;

/**
 * Build the replacement for a key=value match, keeping the shape it came
 * in. A bare `key: value` becomes `key=[placeholder]`, exactly as before
 * 1.1.0; a quoted form keeps its quotes and separator, so stringified
 * JSON stays valid: `"password":"x"` → `"password":"[redacted]"`.
 */
function keyValueReplacer(placeholder: string): SweepRule['replace'] {
  return (match, key) => {
    const head = /^[^:=]*[:=]\s*(\\?["'])?/.exec(match);
    if (!head || !/["']/.test(head[0])) return `${key}=${placeholder}`;
    const open = head[1] ?? '';
    const close = open !== '' && match.length > head[0].length && match.endsWith(open) ? open : '';
    return `${head[0]}${placeholder}${close}`;
  };
}

/**
 * Build a `key=value` / `key: value` rule from a list of key names.
 *
 * Key names may contain `_`, which is matched loosely — `api_key`,
 * `api-key`, `api key` and `apikey` all hit. A key may carry a
 * `prefix_` (`firebase_uid`), and both key and value may be quoted, as
 * `JSON.stringify` and `util.inspect` write them (`"uid":"…"`,
 * `{ uid: '…' }`).
 */
export function keyValueRule(config: {
  name: string;
  /** Key names to match, e.g. `['user_id', 'uid']`. */
  keys: string[];
  /** Placeholder to emit, e.g. `'[user:redacted]'`. */
  placeholder: string;
  /**
   * Minimum value length to treat as sensitive. Guards against shredding
   * ordinary prose — `uid=abc` is not an identifier.
   * @default 8
   */
  minValueLength?: number;
  /**
   * Value character class. Defaults to identifier-ish characters. Secret
   * rules want something greedier.
   * @default '[A-Za-z0-9_-]'
   */
  valueChars?: string;
}): SweepRule {
  const { name, keys, placeholder, minValueLength = 8, valueChars = '[A-Za-z0-9_-]' } = config;
  const keyAlternation = keys
    .map((k) => escape(k).replace(/_/g, '[_\\s-]?'))
    .sort((a, b) => b.length - a.length) // longest first so `user_id` beats `id`
    .join('|');
  const quotedRun = `${valueChars}{${minValueLength},${Math.max(minValueLength, MAX_QUOTED)}}`;
  const value = [
    `"${quotedRun}"`,
    `'${quotedRun}'`,
    String.raw`\\"${quotedRun}\\"`,
    String.raw`\\?["']?${valueChars}{${minValueLength},}`,
  ].join('|');

  return {
    name,
    pattern: String.raw`\b(?<${name}Key>${SNAKE_PREFIX}(?:${keyAlternation}))${SEPARATOR}(?:${value})`,
    replace: keyValueReplacer(placeholder),
  };
}

/** Secret key names. Any word may come before them: `clientSecret`, `refresh_token`. */
const SECRET_KEYS = String.raw`token|access[_\s-]?token|auth[_\s-]?token|authorization|api[_\s-]?key|password|secret`;

/**
 * An unquoted `true`, `false`, `null` or `undefined` is a flag or a
 * missing value, not a secret: `"is_secret":true` and
 * `"refresh_token":null` keep their debugging signal. A quoted `"true"`
 * is still a string, and is redacted.
 */
const NOT_A_LITERAL = String.raw`(?!(?:true|false|null|undefined)(?:[\s,;&"'}\])]|$))`;

/**
 * A secret value: a quoted string redacted whole, spaces and all, or an
 * unquoted run up to the next delimiter (with an optional `Bearer `).
 */
const SECRET_VALUE = [
  String.raw`"(?:[^"\\\r\n]|\\.){1,${MAX_QUOTED}}"`,
  String.raw`'(?:[^'\\\r\n]|\\.){1,${MAX_QUOTED}}'`,
  String.raw`\\"(?:[^"\\\r\n]|\\[^"\r\n]){1,${MAX_QUOTED}}\\"`,
  String.raw`\\?["']?${NOT_A_LITERAL}(?:Bearer\s+)?[^\s,;&"']+`,
].join('|');

/**
 * The default sweep rules — deliberately generic. Anything specific to
 * your domain (a join code, a player id, an internal ticket format)
 * belongs in `rules` at construction time; see {@link keyValueRule}.
 */
export const defaultRules: SweepRule[] = [
  // Secret key=value, including a `Bearer `-prefixed value. The value
  // class is greedy — secrets are opaque bytes and may contain anything
  // that isn't a delimiter. The key may follow any word (`client_secret`,
  // `refreshToken`): unlike an identifier, no ordinary word ends in
  // `password` or `token`. The prefix cannot cross a `-`, so each word is
  // tried from one start only and the sweep stays linear.
  {
    name: 'secretKeyValue',
    pattern: String.raw`\b(?<secretKeyValueKey>[A-Za-z0-9_]*(?:${SECRET_KEYS}))${SEPARATOR}(?:${SECRET_VALUE})`,
    replace: keyValueReplacer('[redacted]'),
  },

  // Identifier key=value. Key-based redaction only sees STRUCTURED keys
  // (`{uid: '…'}`) — an identifier interpolated into a message string
  // needs this free-text rule. A live probe caught exactly that:
  // `uid=FIREBASEUID12345` inside an error message shipped in the clear.
  keyValueRule({
    name: 'identifierKeyValue',
    keys: ['uid', 'user_id', 'account_id', 'customer_id', 'member_id'],
    placeholder: '[user:redacted]',
    minValueLength: 8,
  }),

  // Shareable codes — low sensitivity, but still user data.
  keyValueRule({
    name: 'codeKeyValue',
    keys: ['invite_code', 'access_code', 'referral_code'],
    placeholder: '[code:redacted]',
    minValueLength: 4,
  }),

  // `%40` is `@` percent-encoded, as it arrives in a URL or query string.
  // Every part is bounded (RFC 5321's 64 and 253) and there is no leading
  // `\b`: unbounded, 40k characters of `a.` took 0.8 s to sweep, because
  // each start position rescanned the rest of the input.
  {
    name: 'email',
    pattern: String.raw`[A-Z0-9._%+-]{1,64}(?:@|%40)[A-Z0-9.-]{1,253}\.[A-Z]{2,24}\b`,
    replace: () => '[email:redacted]',
  },

  // A JWT starts a run of base64url characters, so it is tried once per
  // run. A `\b` start fired after every `-` inside one long run, and each
  // start rescanned the run: 80k characters took 1.6 s. The character
  // before the token is matched rather than looked behind at (lookbehind
  // is missing from older Safari), so `replace` puts it back.
  {
    name: 'jwt',
    pattern: String.raw`(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b`,
    replace: (match) => `${/^[A-Za-z0-9_-]/.test(match) ? '' : match[0]}[token:redacted]`,
  },

  {
    name: 'bearerToken',
    pattern: String.raw`\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b`,
    replace: () => 'Bearer [token:redacted]',
  },

  // Stripe-style publishable/secret/restricted keys and webhook signing
  // secrets. Several providers copy this prefix convention.
  {
    name: 'providerKey',
    pattern: String.raw`\b(?:sk|rk|pk|whsec)_[A-Za-z0-9_]{8,}\b`,
    replace: () => '[key:redacted]',
  },
];

const VALID_NAME = /^[A-Za-z][A-Za-z0-9]*$/;

/** Compile rules into one case-insensitive, global, single-pass regex. */
export function buildSweepRegex(rules: SweepRule[]): RegExp {
  const seen = new Set<string>();
  for (const rule of rules) {
    if (!VALID_NAME.test(rule.name)) {
      throw new Error(
        `Invalid sweep rule name "${rule.name}": must be a valid capture-group name ` +
          `(letters and digits, starting with a letter).`,
      );
    }
    if (seen.has(rule.name)) {
      throw new Error(`Duplicate sweep rule name "${rule.name}": names must be unique.`);
    }
    seen.add(rule.name);
  }

  return new RegExp(rules.map((r) => `(?<${r.name}>${r.pattern})`).join('|'), 'gi');
}
