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
   * Regex source, without slashes or flags. Every rule is compiled with
   * `gi`, so `[A-Z]` also matches lower case.
   *
   * It becomes one part of a larger regex, so group with `(?:…)`; a
   * numbered backreference such as `\1` would point at another rule's
   * group, so name your group and use `\k<name>`.
   *
   * It runs over text an attacker controls, so give each repeat an upper
   * limit (`{1,64}`), or a start that cannot match again inside the same
   * run.
   *
   * In a key=value rule, wrap the key in `(?<{name}Key>…)` and it is
   * passed to `replace`; {@link keyValueRule} does this for you.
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

/**
 * What closes a key before its separator: its quote, and the brackets of
 * `ids[0]` or, with `inside`, of `token[value]`. A form encodes those
 * brackets once more than it does its own `=`.
 */
const keyClose = (inside: string) => {
  const p = pct(MAX_ENCODED + 1);
  return String.raw`(?:\[["']?${inside}["']?\]|[\\"'\]]|${p}(?:2[27]|5[CD]|5B${inside}${p}5D)){0,10}`;
};
const KEY_CLOSE = keyClose(String.raw`\d{0,3}`);
const SECRET_KEY_CLOSE = keyClose(String.raw`[\w-]{0,32}`);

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

/* ------------------------------------------------------------------ *
 * Names
 * ------------------------------------------------------------------ */

/**
 * Secret key names as they appear inside text. Any word may come before
 * them, `clientSecret`, `refresh_token`, and more of the name after them,
 * `passwordHash`, `tokens`. Object keys are matched separately, by
 * `defaultKeys` in scrubber.ts: add a new name there and to
 * key-names.test.ts too, or it is redacted in one form and sent in the
 * other.
 */
const SECRET_KEYS = [
  'token',
  String.raw`api[_\s-]?key`,
  String.raw`password(?![_-]?policy)(?:\d|[_-]?confirm(?:ation)?)?`,
  String.raw`secret(?:[_\s-]?(?:access[_\s-]?)?key)?`,
].join('|');

/** `cookie` and `set-cookie`, whose value is a list of `name=value` pairs. */
const COOKIE_KEYS = String.raw`cookies?(?![_-]?consent)`;

/** Names whose value is a scheme and its credentials (`Basic dXNl…`), or a list of `name=value` (`t=1,v1=…`). */
const HEADER_KEYS = [
  'authorization',
  'signature',
  // RFC 7239's `Forwarded: for=…`. The word alone is ordinary English.
  String.raw`forwarded(?![_\s-]?for)(?=[^\r\n]{1,24}?(?:for|by|host|proto)(?:=|${PCT}3D))`,
].join('|');

/** Names a visitor's address travels under, alone or in a list (`203.0.113.7, 10.0.0.1`). */
const ADDRESS_KEYS = [
  String.raw`(?:forwarded|proxied)[_\s-]?for`,
  String.raw`(?:real|connecting)[_\s-]?ip`,
  String.raw`(?:client|peer|remote)[._\s-]?(?:socket[._-]?)?(?:ip|addr(?:ess)?)`,
  String.raw`ip[_\s-]?address`,
].join('|');

// `firebase_uid` is listed for `firebaseUid`: the prefix a rule allows ends in `_`.
const IDENTIFIER_KEYS = ['uid', 'firebase_uid', 'user_id', 'account_id', 'customer_id', 'member_id'];
const CODE_KEYS = ['invite_code', 'access_code', 'referral_code'];

/** A list of key names as one alternation, each `_` matched loosely. */
const anyOf = (keys: string[]) =>
  keys
    .map((k) => escape(k).replace(/_/g, '[_\\s-]?'))
    .sort((a, b) => b.length - a.length) // longest first so `user_id` beats `id`
    .join('|');

/**
 * More of a name after the part that makes it secret: the `s` of
 * `tokens`, `passwordHash`, `token.value`, the `.0` of a cookie sent in
 * pieces. What is left readable is what only looks like one:
 *
 * - other words, and the names of errors (`tokenizer`, `TokenExpiredError`);
 * - a count, which is a bare number (`max_tokens=4096`, `token_count: 5`);
 * - a host and its port, or a line and column (`token-service:3000/`,
 *   `cookie-parser.js:12:34`);
 * - a property in a source line (`tokens.colors.gold : x`), which unlike a
 *   dotted key has a space before what follows it.
 */
const KEY_SUFFIX = (() => {
  const otherWord = String.raw`i[sz](?:e[drs]?|ing|ation)\b|ar[iy]\b|less\b|smanager\b|\w{0,40}(?:error|exception)s?\b`;
  const count =
    String.raw`(?:s|s?[._-]?(?:count|limit|total|used|left|remaining|per|size|len|usage|budget|cached)[\w.-]{0,24})` +
    String.raw`${KEY_CLOSE}${SPACE}${SEPARATOR}${SPACE}-?\d{1,15}(?:\.\d{1,15})?(?:[\s,;&"'\\)\]}%]|$)`;
  const dotted = String.raw`[\w-]{0,40}(?:\.[\w-]{1,32}){1,3}(?=[\\"'\]]{0,8}(?:[:=](?![=>])|${PCT}(?:22|3[AD])))`;
  return String.raw`(?:(?!${otherWord}|${count})(?:${dotted}|[\w-]{1,40})(?!:\d{1,6}(?:\/|:\d{1,6}(?![\w-]))))?`;
})();

const ANY_SECRET = [SECRET_KEYS, COOKIE_KEYS, HEADER_KEYS, ADDRESS_KEYS].join('|');
const ANY_IDENTIFIER = anyOf([...IDENTIFIER_KEYS, ...CODE_KEYS]);

/**
 * Another key, right here. Only the names redacted anyway are looked for,
 * so a key found this way is always caught on its own.
 */
const nextKey = (separator = SEPARATOR, identifiers = ANY_IDENTIFIER) =>
  String.raw`["']?(?:[\w-]{0,40}?(?:${ANY_SECRET})[\w.-]{0,40}|(?:[\w-]{0,30}[_-])?(?:${identifiers}))["']?\s{0,8}${separator}`;

/** Whitespace and line breaks, plain, encoded, or escaped inside stringified JSON. */
const BLANK = String.raw`(?:\s|\+|${PCT}(?:20|0[9AD])|\\{1,7}[nrt])*`;
/** The words that come before a credential in an `Authorization` header. */
const SCHEME = 'Bearer|Basic|Digest|Token|Negotiate';
/** A credential, or what an earlier sweep made of one, unless that was an item of a cookie list. */
const CREDENTIAL = String.raw`(?:(?:${SCHEME})\s|\[(?:\w{1,16}:)?redacted\](?!["']?\s{0,8};))`;

/**
 * Not an empty key with another after it: in a form or a header dump,
 * `Token:` must not take the `Password` of the next line for its value
 * and leave the password behind.
 *
 * Stands once, before the value. Repeated in each form a value can take,
 * it made Node spend a second compiling the sweep.
 */
const notBefore = (next: string) => `(?!${SEPARATOR}${next})`;

/** An address or an identifier never holds a name, so any key after it is the next one. */
const ADDRESS_NOT_EMPTY = notBefore(BLANK + nextKey());
/** A secret may (`password=token=x`), so the next key has to be on a line of its own, or be a credential. */
const SECRET_NOT_EMPTY = notBefore(
  String.raw`(?:(?:[^\S\r\n]|\+|${PCT}(?:20|09))*(?:[\r\n]|${PCT}0[AD]|\\{1,7}[nr])${BLANK}${nextKey()}` +
    String.raw`|${SPACE}authorization["']?\s{0,8}[:=]\s{0,8}["']?${CREDENTIAL})`,
);
/**
 * After a header only `Name: `, `name = ` or `name=Bearer ` starts the
 * next one: `name=` is a cookie, or one part of a signature. A quote that
 * does not close after the name opens the value.
 */
const HEADER_SEPARATOR = String.raw`(?:\s=|[:=](?=\s[^;]|["']?${CREDENTIAL})|:(?=["'\s\[]))`;
const HEADER_NOT_EMPTY = notBefore(
  String.raw`${BLANK}(?=["'][\w.-]{1,90}["']|[\w-])${nextKey(HEADER_SEPARATOR)}`,
);

/* ------------------------------------------------------------------ *
 * Replacing
 * ------------------------------------------------------------------ */

/** `head`: everything in a match up to its value, split into key, key close, separator and opening quote. */
const HEAD = new RegExp(
  `^((?:${AFTER_ENCODED})?[\\s\\S]*?)(${SECRET_KEY_CLOSE})(${SPACE})(${SEPARATOR})(${SPACE})(${OPEN_QUOTE})?`,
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
    if (!head) return key ? `${key}=${placeholder}` : placeholder;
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
  const keyAlternation = anyOf(keys);
  const identifiers = anyOf([...IDENTIFIER_KEYS, ...CODE_KEYS, ...keys]);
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
      `${KEY_CLOSE}${SPACE}${notBefore(BLANK + nextKey(SEPARATOR, identifiers))}${SEPARATOR}${SPACE}(?:${value})`,
    replace: keyValueReplacer(placeholder),
  };
}

/* ------------------------------------------------------------------ *
 * Secret values
 * ------------------------------------------------------------------ */

/** Where an unquoted value ends, `level` rounds of encoding deep. */
function valueEnd(level: number): { end: string; closing: string } {
  // A quote ends a value unless more of the value follows it, as in
  // Python's `token=b'…'` or the apostrophe `encodeURIComponent` leaves.
  // In `href="?token=x"title="…"` what follows is the next attribute.
  const end = String.raw`(?:[\s,;&]|["'](?:(?![\w%-])|(?=[\w:-]{1,32}["']?[:=]["'])))`;
  const closing = String.raw`[\]}]`;
  if (level === 0) return { end, closing };
  return {
    // Tab, newline, space, `"`, `&`, `'`, `,` and `;`, encoded.
    end: `(?:${end}|${pct(level)}(?:0[9AD]|2[0267C]|3B))`,
    closing: `(?:${closing}|${pct(level)}[57]D)`,
  };
}

/**
 * After a backslash: the rest of a line break inside stringified JSON
 * (`\r\n`, two letters each) and a key on the next line. Only a key whose
 * value stands apart from it, `name: x`, `name = x` or `name="x y"`, needs
 * the value before it to end here: `name=x` has no space to stop at, and
 * is redacted along with it.
 */
const ESCAPED_BREAK =
  String.raw`\\{0,6}[nr](?:\\{1,7}[nrt]|[^\S\r\n]){0,8}["']?[\w.-]{1,64}["']?` +
  String.raw`(?::\s|\s{1,4}[:=]|=(?:\\{0,7}["']|(?:Bearer|Basic)\s))`;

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
    ? String.raw`(?:[^${delimiters}\]}\\]|\\(?!${ESCAPED_BREAK})|(?!${end}|${trailing})[\]}"'])+`
    : String.raw`(?:[^${delimiters}\]}%]|(?!${end}|${trailing})[\]}"'%])+`;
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

/**
 * The inside of a string in quotes `q`, with its backslash escapes, up to
 * the closing quote or the end of the line. `\\"` closes the string only
 * where a string can end: `util.inspect` prints the `\"` inside one as `\\"`.
 */
const stringBody = (q: string) =>
  String.raw`[^${q}\\\r\n]*(?:(?:\\\\${q}(?!\s{0,8}(?:[,;:&}\])"']|$)|[\s|-]{1,8}[\w.-]{1,64}["']?[:=])|\\[\s\S])[^${q}\\\r\n]*)*${q}?`;
/** A string whose quotes each carry `n` backslashes, up to the next quote with just as many. */
const escapedString = (n: number, some: '+' | '*') =>
  String.raw`\\{${n}}"(?:\\{${n + 1},15}"|(?!\\{${n}}")[^"\r\n])${some}(?:\\{${n}}")?`;
/** JSON inside one, two or three JSON strings, or (2) printed by `util.inspect`, which doubles each backslash. */
const ESCAPE_DEPTHS = [7, 3, 2, 1];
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
  ...ESCAPE_DEPTHS.map((n) => escapedString(n, '+')),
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

/** An address in brackets, `[2001:db8::1]`, which is not a list. */
const BRACKETED_ADDRESS = String.raw`\[[0-9A-F]{0,4}:[0-9A-F:.]{0,40}(?:%[\w.-]{1,16})?\]`;

/**
 * A value in quotes or brackets of its own. It is tried first, whatever
 * the separator was written as, and in one place for every kind of name:
 * it is most of the pattern, and a copy for each kind took Node nine
 * times as long to compile.
 */
const ENCLOSED = String.raw`${SEPARATOR}${SPACE}(?!${BRACKETED_ADDRESS})(?:\[redacted\]|${QUOTED}|${BRACKETED}(?:${unquoted(0)})?|${ENCODED_BRACKETED})`;

const LEVELS = Array.from({ length: MAX_ENCODED }, (_, i) => i + 1);

/** The separator and unquoted value of a secret, with an optional `Bearer `. */
const SECRET_PAIR = [
  String.raw`${PLAIN_SEPARATOR}${SPACE}${OPEN_QUOTE}?${notALiteral(0)}(?:Bearer\s+(?!${nextKey()}))?${unquoted(0)}`,
  ...LEVELS.map(
    (level) =>
      String.raw`${pctAt(level)}3[AD]${SPACE}${notALiteral(level)}(?:Bearer(?:\s|\+|${PCT}20)+)?${unquoted(level)}`,
  ),
].join('|');

/** A header's value inside a link: up to the next parameter, whatever is in it. */
const ENCODED_HEADERS = LEVELS.map(
  (level) =>
    String.raw`${pctAt(level)}3[AD]${SPACE}${notALiteral(level)}(?:[^\s&"%]|%(?!(?:25){0,${level - 1}}(?:0[AD]|2[26])))+`,
);

/** The separator and value of a header: its scheme, its first item, and the `; name=value` items after it. */
const HEADER_PAIR = (() => {
  // `Basic x`, or any one word before something that looks like a
  // credential. The credential may be on the next line; another key is not one.
  const scheme =
    String.raw`(?:(?:${SCHEME})|[A-Z][\w-]{0,31}(?=\s+[^\s,;"']{0,128}[\d=_+/]))` +
    String.raw`(?:[^\S\r\n]+|[^\S\r\n]*[\r\n]\s*(?!${nextKey()}))(?!${nextKey(HEADER_SEPARATOR)})`;
  const named = String.raw`[\w.!$%*+^|~-]{1,128}=`;
  const items = (run: string) =>
    String.raw`(?:${scheme})?(?:${named}"[^"\r\n]*"?|${run})(?:\s*[,;]\s*${named}(?:"[^"\r\n]*"?|(?:(?:${SCHEME})[^\S\r\n]+)?${run})?)*`;
  return [
    // After `=` an `&` starts the next parameter; in a header it is part of the value.
    String.raw`=+(?![=>])${SPACE}${OPEN_QUOTE}?${notALiteral(0)}${items(unquoted(0))}`,
    String.raw`(?=:|=+>)${PLAIN_SEPARATOR}${SPACE}${OPEN_QUOTE}?${notALiteral(0)}${items(unquoted(0, String.raw`\s,;"'`))}`,
    ...ENCODED_HEADERS,
  ].join('|');
})();

/** The separator and value of an address, and the addresses after it. Nothing else is one more item of the list. */
const ADDRESS_PAIR = (() => {
  // As a proxy writes it: `203.0.113.7`, `2001:db8::1`, `[2001:db8::1]:4711`.
  const address = String.raw`(?:\[?(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-F]{0,4}:[0-9A-F]{0,4}:[0-9A-F:.]{0,40}(?:%[\w.-]{1,16})?)\]?(?::\d{1,5})?)`;
  const more = String.raw`(?:(?:\s*[,;]\s*|[^\S\r\n]+)(?:${address}|unknown\b))*`;
  return [
    String.raw`${PLAIN_SEPARATOR}${SPACE}${OPEN_QUOTE}?${notALiteral(0)}(?:(?:,\s*)?${address}(?![^\s,;&"'\]})])|${unquoted(0)})${more}`,
    ...ENCODED_HEADERS,
  ].join('|');
})();

/**
 * A raw `cookie: a=1; b=2` header is redacted to the end of its line, and
 * of the next while a `;` or `,` runs on into it. The values hold
 * anything, spaces and JSON included, so the only end looked for is the
 * quote around the whole header (`-H 'Cookie: a=1'`): one that no `=`,
 * `:` or bracket opened inside it.
 */
const COOKIE_PAIR = (() => {
  const line =
    String.raw`(?:[=:,{\[][^\S\r\n]?(?:"[^"\r\n]*"|'[^'\r\n]*')` +
    String.raw`|[;,][^\S\r\n]{0,8}(?:\r\n?|\n)[^\S\r\n]{0,64}(?=[^\s=:;"']{1,128}=)` +
    String.raw`|[^\s"']|["'](?![\]})]{0,8}(?:[\s,]|$)|[\w:-]{1,32}=["'])|[^\S\r\n]+(?=\S))+`;
  return [
    // A first value in quotes or braces, `cookie: "a=1"; b=2`.
    String.raw`${PLAIN_SEPARATOR}${SPACE}(?:"[^"\r\n]*"|'[^'\r\n]*'|\{[^{}\r\n]{0,512}\})[^\S\r\n]{0,8};${line}`,
    // Only a list of cookies: `Failed to set cookie: domain mismatch` is a sentence.
    String.raw`(?=:|=+>)${PLAIN_SEPARATOR}${SPACE}(?=[^\s=;,"'\[{][^\s=;,"']{0,127}[=;])${line}`,
  ].join('|');
})();

/** A key: any word before one of `keys`, the rest of its name, and what closes it. */
const named = (keys: string, notEmptyKey: string) =>
  `[A-Za-z0-9_]*(?:${keys})${KEY_SUFFIX}${SECRET_KEY_CLOSE}${SPACE}${notEmptyKey}`;

/**
 * A password in a connection address, `scheme://user:password@host`, at
 * one level of encoding, up to the last `@`: an unescaped password may hold
 * one. The user goes with it: it can be an email or a key. A run of
 * digits up to the path is a port, not a password.
 */
function credentials(level: number): string {
  if (level === 0) {
    return (
      String.raw`\b[A-Z0-9][A-Z0-9+.-]{0,30}:(?:\\{0,3}\/){2}[^\s:/?#"'<>\[\]\\]{0,128}:(?!\d{1,5}(?:[/?#\s]|$))` +
      // The last `@` that does not start a path, as `/@scope/pkg` does.
      String.raw`(?:[^\s"'<>]{0,${MAX_PASSWORD}}[^\s"'<>/]@|[^\s"'<>]{1,${MAX_PASSWORD}}@)`
    );
  }
  const p = pctAt(level);
  return (
    String.raw`\b[A-Z0-9](?:[A-Z0-9+.-]|${p}2B){0,30}${p}3A${p}2F${p}2F(?:(?!${p}(?:2[23F]|3[AF]))[^\s&"'<>]){0,256}${p}3A` +
    String.raw`(?!\d{1,5}(?:${p}(?:2[23F]|3F)|[\s&"']|$))(?:(?!${p}(?:2[23F]|3F))[^\s&"'<>]){1,${MAX_PASSWORD}}${p}40`
  );
}

/**
 * The default sweep rules — deliberately generic. Anything specific to
 * your domain (a join code, a player id, an internal ticket format)
 * belongs in `rules` at construction time; see {@link keyValueRule}.
 */
/** Keys whose provider marks them with a prefix. */
const PROVIDER_KEYS = [
  // Stripe's publishable, secret and restricted keys and webhook signing
  // secrets. Several providers copy this convention.
  String.raw`(?:sk|rk|pk|whsec)_[A-Za-z0-9_]{8,}`,
  // OpenAI and Anthropic. The middle word keeps out a CSS class (`sk-loading-spinner`).
  String.raw`sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{16,}`,
  // GitHub, both kinds of token.
  String.raw`(?:gh[opsur]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})`,
  // Slack.
  String.raw`xox[abeoprs]-[A-Za-z0-9-]{10,}`,
  // An AWS access key id: always 20 characters.
  String.raw`AKIA[A-Z0-9]{16}`,
].join('|');

const ENCODED_START = new RegExp(`^${AFTER_ENCODED}`, 'i');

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
      // A line of cookies may start with a quote, so it comes before ENCLOSED.
      String.raw`\b(?:${named(COOKIE_KEYS, HEADER_NOT_EMPTY)}(?:${COOKIE_PAIR})` +
      `|(?:${named(SECRET_KEYS, SECRET_NOT_EMPTY)}|${named(`${COOKIE_KEYS}|${HEADER_KEYS}|${ADDRESS_KEYS}`, HEADER_NOT_EMPTY)})${ENCLOSED}` +
      `|${named(SECRET_KEYS, SECRET_NOT_EMPTY)}(?:${SECRET_PAIR})` +
      `|${named(`${COOKIE_KEYS}|${HEADER_KEYS}`, HEADER_NOT_EMPTY)}(?:${HEADER_PAIR})` +
      `|${named(ADDRESS_KEYS, ADDRESS_NOT_EMPTY)}(?:${ADDRESS_PAIR}))`,
    replace: keyValueReplacer('[redacted]'),
  },

  // Identifier key=value. Key-based redaction only sees STRUCTURED keys
  // (`{uid: '…'}`) — an identifier interpolated into a message string
  // needs this free-text rule. A live probe caught exactly that:
  // `uid=FIREBASEUID12345` inside an error message shipped in the clear.
  keyValueRule({
    name: 'identifierKeyValue',
    keys: IDENTIFIER_KEYS,
    placeholder: '[user:redacted]',
    minValueLength: 8,
  }),

  // Shareable codes — low sensitivity, but still user data.
  keyValueRule({
    name: 'codeKeyValue',
    keys: CODE_KEYS,
    placeholder: '[code:redacted]',
    minValueLength: 4,
  }),

  // The password in `postgres://user:password@host`. It starts at the
  // scheme and comes before the email rule, which reads `password@host.com`
  // as an address and misses `password@localhost`.
  {
    name: 'connectionPassword',
    pattern: `(?:${credentials(0)}|${credentials(1)}|${credentials(2)})`,
    replace: (match) => {
      const scheme = /^[\s\S]*?(?:\/\\*\/|(?:%(?:25)*2F){2})/i.exec(match)?.[0] ?? '';
      const at = /(?:@|%(?:25)*40)$/i.exec(match)?.[0] ?? '';
      return `${scheme}[redacted]${at}`;
    },
  },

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

  {
    name: 'providerKey',
    pattern: String.raw`(?:\b|${AFTER_ENCODED})(?:${PROVIDER_KEYS})\b`,
    replace: (match) => `${ENCODED_START.exec(match)?.[0] ?? ''}[key:redacted]`,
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
