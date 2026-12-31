/**
 * Value-level sweep rules, compiled into ONE regex applied in a single
 * pass — never a chain of `.replace()` calls — with NAMED capture groups.
 * Why both, and why every rule must stay linear: README.md, "The design
 * decisions that matter".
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
 * A `keyValueRule` value inside quotes longer than this is matched up to
 * the end of its run of value characters rather than its closing quote.
 */
const MAX_QUOTED = 512;

/** How many items (a string counts as one) of an unclosed list are redacted before the rest is read as text again. */
const MAX_LIST_ITEMS = 20_000;

/** The longest password looked for in a connection address. */
const MAX_PASSWORD = 512;

/* ------------------------------------------------------------------ *
 * The shapes a `key=value` takes in text
 *
 * The same pair arrives plain (`token=x`), quoted (`"token":"x"`),
 * quoted inside a string (`\"token\":\"x\"`), bracketed (`user[token]=x`)
 * and percent-encoded, once for every URL it was put inside
 * (`token%3Dx`, `token%253Dx`). The pieces below describe each part of a
 * pair in all of those shapes, and every key=value rule is built from
 * them, so a rule cannot know one shape and miss another.
 *
 * Two things keep them linear. Each piece can be read in one way only,
 * and a quoted or bracketed value ALWAYS matches once it has started: its
 * closing quote or bracket is optional, so an unclosed one is redacted to
 * the end of its line or list instead of being given up and scanned again
 * from the next key.
 * ------------------------------------------------------------------ */

/** How many times over a pair may be percent-encoded and still be read. */
const MAX_ENCODED = 3;

/** `%`, as written after one to `levels` rounds of encoding: `%`, `%25`, `%2525`. */
const pct = (levels: number) => `%(?:25){0,${levels - 1}}`;
/** `%`, as written after exactly `level` rounds of encoding. */
const pctAt = (level: number) => `%${'25'.repeat(level - 1)}`;
const PCT = pct(MAX_ENCODED);

/** An encoded separator (`%3F`, `%26`, `%3D`…) right before a word: its last digit hides the word's `\b`. */
const AFTER_ENCODED = String.raw`${PCT}[2-7][0-9A-F]`;

/** Whitespace, plain or encoded. */
const SPACE = String.raw`(?:\s|\+|${PCT}(?:20|0[9AD]))*`;

/** What closes a key before its separator: its quote, and the brackets of `user[password]` or `user[password][]`. */
const KEY_CLOSE = String.raw`(?:\[\d{0,3}\]|[\\"'\]]|${PCT}(?:2[27]|5[CD]|5B\d{0,3}${PCT}5D)){0,10}`;

/**
 * `:`, `=`, `===`, `:=` or the `=>` of a printed Map. The lookahead makes
 * it all or nothing: `token === null` must not match as `token ==` with
 * the value `=`.
 */
const PLAIN_SEPARATOR = String.raw`[:=][=>]*(?![=>])`;
/** Any separator, plain or encoded (`%3D`, `%3A`, `%3D%3E`). */
const SEPARATOR = String.raw`(?:${PLAIN_SEPARATOR}|${PCT}3(?:A|D(?:${PCT}3E)?))`;

/** The quote that opens a value: plain, escaped inside a string, or encoded. */
const OPEN_QUOTE = String.raw`(?:\\{0,7}["']|(?:${PCT}5C)?${PCT}2[27])`;

/** `head`: everything in a match up to its value, split into key, key close, separator and opening quote. */
const HEAD = new RegExp(
  `^((?:${AFTER_ENCODED})?[\\s\\S]*?)(${KEY_CLOSE})(${SPACE})(${SEPARATOR})(${SPACE})(${OPEN_QUOTE})?`,
  'i',
);

/**
 * Build the replacement for a key=value match, keeping the shape it came
 * in. A bare `key: value` becomes `key=[placeholder]`, exactly as before
 * 1.1.0; any other form keeps its quotes and separator, so stringified
 * JSON stays valid (`"password":"x"` → `"password":"[redacted]"`) and an
 * encoded link stays a link.
 */
function keyValueReplacer(placeholder: string): SweepRule['replace'] {
  return (match, key) => {
    const head = HEAD.exec(match);
    if (!head) return `${key}=${placeholder}`;
    const [whole, name, close, , separator, , open = ''] = head;
    if (close === '' && open === '' && /^[:=]$/.test(separator)) return `${name}=${placeholder}`;
    const closed = open !== '' && match.length > whole.length && match.endsWith(open);
    return `${whole}${placeholder}${closed ? open : ''}`;
  };
}

/**
 * An optional `prefix_` on a key, so `client_secret=`, `refresh_token=`
 * and `firebase_uid=` reach their key: `_` is a word character, so the
 * leading `\b` never fires between it and the key. Anchored on `_` rather
 * than a free `[\w-]*`, which would also turn `fluid=` into a `uid`.
 */
const SNAKE_PREFIX = String.raw`(?:[A-Za-z0-9]*_)*`;

/**
 * Build a `key=value` / `key: value` rule from a list of key names.
 *
 * Key names may contain `_`, which is matched loosely — `api_key`,
 * `api-key`, `api key` and `apikey` all hit. A key may carry a
 * `prefix_` (`firebase_uid`) or sit in brackets (`filter[uid]`), both
 * key and value may be quoted, as `JSON.stringify` and `util.inspect`
 * write them (`"uid":"…"`, `{ uid: '…' }`), and the whole pair may be
 * percent-encoded, as it is inside a link.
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
    `${OPEN_QUOTE}?${valueChars}{${minValueLength},}`,
  ].join('|');

  return {
    name,
    pattern:
      String.raw`(?:\b|${AFTER_ENCODED})(?<${name}Key>${SNAKE_PREFIX}(?:${keyAlternation}))` +
      `${KEY_CLOSE}${SPACE}${SEPARATOR}${SPACE}(?:${value})`,
    replace: keyValueReplacer(placeholder),
  };
}

/* ------------------------------------------------------------------ *
 * Secret values
 * ------------------------------------------------------------------ */

/**
 * Secret key names as they appear inside text. Any word may come before
 * them: `clientSecret`, `refresh_token`. Object keys are matched
 * separately, by `defaultKeys` in scrubber.ts: add a new name there and
 * to key-names.test.ts too, or it is redacted in one form and sent in the
 * other.
 */
const SECRET_KEYS = [
  'token',
  String.raw`api[_\s-]?key`,
  String.raw`password(?:\d|[_-]?confirm(?:ation)?)?`,
  String.raw`secret(?:[_\s-]?(?:access[_\s-]?)?key)?`,
].join('|');

/**
 * Secret names whose value is a header: a scheme and its credentials
 * (`Basic dXNl…`), or a list (`a=1; b=2`, `203.0.113.7, 10.0.0.1`). The
 * second half are the names a visitor's address travels under.
 */
const HEADER_KEYS = [
  'authorization',
  'cookies?',
  'signature',
  String.raw`(?:forwarded|proxied)[_\s-]?for`,
  // RFC 7239's `Forwarded: for=…`. The word alone is ordinary English.
  String.raw`forwarded(?=[^\r\n]{1,24}?(?:for|by|host|proto)(?:=|${PCT}3D))`,
  String.raw`(?:real|connecting)[_\s-]?ip`,
  String.raw`(?:client|peer|remote)[._\s-]?(?:ip|addr(?:ess)?)`,
  String.raw`ip[_\s-]?address`,
].join('|');

/** Where an unquoted value ends, `level` rounds of encoding deep. */
function valueEnd(level: number): { end: string; closing: string } {
  const end = String.raw`[\s,;&"']`;
  const closing = String.raw`[\]}]`;
  if (level === 0) return { end, closing };
  return {
    // Tab, newline, space, `"`, `&`, `'`, `,` and `;`, encoded.
    end: `(?:${end}|${pct(level)}(?:0[9AD]|2[0267C]|3B))`,
    closing: `(?:${closing}|${pct(level)}[57]D)`,
  };
}

/**
 * An unquoted value, up to the delimiter that ends it. A closing bracket
 * is left out when nothing but brackets follows it (`{"token":123}`), and
 * kept when more of the value does (`password=a}b`).
 *
 * `level` is the encoding its SEPARATOR was written in: after `=` an
 * `%26` is an `&` inside the value, after `%3D` it is the next parameter.
 */
function unquoted(level: number, delimiters = String.raw`\s,;&"'`): string {
  const { end, closing } = valueEnd(level);
  const trailing = `${closing}(?:${closing}){0,8}(?:${end}|$)`;
  return level === 0
    ? String.raw`(?:[^${delimiters}\]}]|(?!${trailing})[\]}])+`
    : String.raw`(?:[^${delimiters}\]}%]|(?!${end}|${trailing})[\]}%])+`;
}

/**
 * An unquoted `true`, `false`, `null` or `undefined` is a flag or a
 * missing value, not a secret: `"is_secret":true` and
 * `"refresh_token":null` keep their debugging signal. A quoted `"true"`
 * is still a string, and is redacted. `redacted]` is the end of this
 * package's own `[token:redacted]`, met on a second sweep.
 */
function notALiteral(level: number): string {
  const { end, closing } = valueEnd(level);
  return String.raw`(?!(?:true|false|null|undefined)(?:${end}|${closing}|\)|$)|redacted\])`;
}

/** The inside of a string in quotes `q`, with its backslash escapes, up to the closing quote or the end of the line. */
const stringBody = (q: string) => String.raw`[^${q}\\\r\n]*(?:\\[\s\S][^${q}\\\r\n]*)*${q}?`;
/** A string whose quotes are themselves escaped `n` deep, as in JSON inside a JSON string. */
const escapedString = (n: number, some: '+' | '*') =>
  String.raw`\\{${n}}"(?:\\{${2 * n + 1}}"|(?!\\{${n}}")[^"\r\n])${some}(?:\\{${n}}")?`;
/** A string in encoded quotes. Raw `&` and `'` may be inside one: `encodeURI` leaves them. */
const encodedString = (level: number, quote: '22' | '27') => {
  const p = pctAt(level);
  return String.raw`(?:${p}5C)?${p}${quote}(?:${p}5C${p}[0-9A-F]{2}|(?!${p}${quote})[^\s"])+(?:(?:${p}5C)?${p}${quote})?`;
};
const ENCODED_STRINGS = [1, 2, 3].flatMap((level) => [encodedString(level, '22'), encodedString(level, '27')]);

/** A quoted secret, redacted whole however long it is, spaces and all. */
const QUOTED = [
  `"(?=[^"\\r\\n])${stringBody('"')}`,
  `'(?=[^'\\r\\n])${stringBody("'")}`,
  escapedString(3, '+'),
  escapedString(1, '+'),
  ...ENCODED_STRINGS,
].join('|');

/**
 * A list or an object, redacted up to the bracket that closes it.
 * Brackets inside strings do not count. Nesting is followed four deep;
 * below that the first closing bracket ends the innermost level.
 */
const BRACKETED = (() => {
  const strings = [escapedString(1, '*'), `"${stringBody('"')}`, `'${stringBody("'")}`].join('|');
  const list = (item: string) => String.raw`[\[{](?:${item}){0,${MAX_LIST_ITEMS}}[\]}]?`;
  let nested = list(String.raw`${strings}|[^"'\]}]`);
  for (let depth = 0; depth < 4; depth++) nested = list(String.raw`${strings}|${nested}|[^"'\[\]{}]`);
  return nested;
})();

/** A list or an object in encoded brackets: the rest of the encoded text, which has no plain `&` or space. */
const ENCODED_BRACKETED = String.raw`${PCT}[57]B(?:${ENCODED_STRINGS.join('|')}|[^\s"&])*`;

/** A value in quotes or brackets of its own. These come first, whatever the separator was written as. */
const ENCLOSED = String.raw`${SEPARATOR}${SPACE}(?:\[redacted\]|${QUOTED}|${BRACKETED}(?:${unquoted(0)})?|${ENCODED_BRACKETED})`;

const LEVELS = Array.from({ length: MAX_ENCODED }, (_, i) => i + 1);

/** The separator and value of a secret: enclosed, or an unquoted run with an optional `Bearer `. */
const SECRET_PAIR = [
  ENCLOSED,
  String.raw`${PLAIN_SEPARATOR}${SPACE}${OPEN_QUOTE}?${notALiteral(0)}(?:Bearer\s+)?${unquoted(0)}`,
  ...LEVELS.map(
    (level) =>
      String.raw`${pctAt(level)}3[AD]${SPACE}${notALiteral(level)}(?:Bearer(?:\s|\+|${PCT}20)+)?${unquoted(level)}`,
  ),
].join('|');

/** The separator and value of a header: its scheme, its first item, and the `; name=value` or `, address` items after it. */
const HEADER_PAIR = (() => {
  // `Basic x`, or any one word before something that looks like a credential.
  const scheme = String.raw`(?:(?:Bearer|Basic|Digest|Token|Negotiate)|[A-Z][\w-]{0,31}(?=\s+[^\s,;"']{0,128}[\d=_+/]))\s+`;
  const named = String.raw`[\w.!$%*+^|~-]{1,128}=`;
  const address = String.raw`(?:(?=[0-9A-F\[]{0,5}[.:])[0-9A-F.:\[\]]{2,64}|unknown)`;
  const items = (run: string) =>
    String.raw`(?:${scheme})?(?:${named}"[^"\r\n]*"?|${run})` +
    String.raw`(?:\s*[,;]\s*(?:${named}(?:"[^"\r\n]*"?|${run})?|${address}))*`;
  return [
    ENCLOSED,
    // After `=` an `&` starts the next parameter; in a header it is part of the value.
    String.raw`=+(?![=>])${SPACE}${OPEN_QUOTE}?${notALiteral(0)}${items(unquoted(0))}`,
    String.raw`(?=:|=+>)${PLAIN_SEPARATOR}${SPACE}${OPEN_QUOTE}?${notALiteral(0)}${items(unquoted(0, String.raw`\s,;"'`))}`,
    ...LEVELS.map(
      (level) =>
        String.raw`${pctAt(level)}3[AD]${SPACE}${notALiteral(level)}(?:[^\s&"%]|%(?!(?:25){0,${level - 1}}(?:0[AD]|2[26])))+`,
    ),
  ].join('|');
})();

/**
 * A password in a connection address, `scheme://user:password@host`, at
 * one level of encoding. The user goes with it: it can be an email or a
 * key. A run of digits up to the path is a port, not a password.
 */
function credentials(level: number): string {
  if (level === 0) {
    return (
      String.raw`\b[A-Z0-9][A-Z0-9+.-]{0,30}:(?:\\{0,3}\/){2}[^\s:/?#"'<>\[\]\\]{0,128}:(?!\d{1,5}(?:[/?#\s]|$))` +
      String.raw`(?:[^\s"'<>/?#]{1,${MAX_PASSWORD}}@|[^\s"'<>@]{1,${MAX_PASSWORD}}@)`
    );
  }
  const p = pctAt(level);
  return (
    String.raw`\b[A-Z0-9][A-Z0-9+.-]{0,30}${p}3A${p}2F${p}2F(?:(?!${p}(?:2[23F]|3[AF]))[^\s&"'<>]){0,256}${p}3A` +
    String.raw`(?!\d{1,5}(?:${p}(?:2[23F]|3F)|[\s&"']|$))(?:(?!${p}(?:2[23F]|3F))[^\s&"'<>]){1,${MAX_PASSWORD}}${p}40`
  );
}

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
    pattern:
      String.raw`\b(?:(?<secretKeyValueKey>[A-Za-z0-9_]*(?:${SECRET_KEYS}))${KEY_CLOSE}${SPACE}(?:${SECRET_PAIR})` +
      `|[A-Za-z0-9_]*(?:${HEADER_KEYS})${KEY_CLOSE}${SPACE}(?:${HEADER_PAIR}))`,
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

  // `%40` is `@` percent-encoded, as it arrives in a URL or query string,
  // and `%2540` the same inside an encoded link. Every part is bounded
  // (RFC 5321's 64 and 253) and there is no leading `\b`: unbounded, 40k
  // characters of `a.` took 0.8 s to sweep, because each start position
  // rescanned the rest of the input.
  {
    name: 'email',
    pattern: String.raw`[A-Z0-9._%+-]{1,64}(?:@|${PCT}40)[A-Z0-9.-]{1,253}\.[A-Z]{2,24}\b`,
    replace: () => '[email:redacted]',
  },

  // A JWT starts a run of base64url characters, so it is tried once per
  // run. A `\b` start fired after every `-` inside one long run, and each
  // start rescanned the run: 80k characters took 1.6 s. What comes before
  // the token is matched rather than looked behind at (lookbehind is
  // missing from older Safari), so `replace` puts it back.
  {
    name: 'jwt',
    pattern: String.raw`(?:^|[^A-Za-z0-9_-]|${AFTER_ENCODED})eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b`,
    replace: (match) => `${match.slice(0, match.search(/eyJ/i))}[token:redacted]`,
  },

  {
    name: 'bearerToken',
    pattern: String.raw`(?:\b|${AFTER_ENCODED})Bearer(?:\s|\+|${PCT}20)+(?:[A-Za-z0-9\-._~+/]|${PCT}(?:2[BF]|3D))+=*\b`,
    replace: (match) => `${match.slice(0, match.search(/bearer/i))}Bearer [token:redacted]`,
  },

  // Stripe-style publishable/secret/restricted keys and webhook signing
  // secrets. Several providers copy this prefix convention.
  {
    name: 'providerKey',
    pattern: String.raw`(?:\b|${AFTER_ENCODED})(?:sk|rk|pk|whsec)_[A-Za-z0-9_]{8,}\b`,
    replace: (match) => `${match.slice(0, match.search(/(?:sk|rk|pk|whsec)_/i))}[key:redacted]`,
  },

  // The password in `postgres://user:password@host`. It starts at the
  // scheme, so it wins over the email rule, which reads `password@host.com`
  // as an address and misses `password@localhost`.
  {
    name: 'connectionPassword',
    pattern: `(?:${credentials(0)}|${credentials(1)}|${credentials(2)})`,
    replace: (match) =>
      match.replace(
        /^([^:%]*(?::|%(?:25)*3A)(?:\\*\/|%(?:25)*2F){2})[\s\S]*?(@|%(?:25)*40)$/i,
        '$1[redacted]$2',
      ),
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
