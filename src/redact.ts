// Redaction of free text (Auth0 descriptions, error messages, Action console lines). Structured log
// fields are never printed unless they are on the allowlist in events.ts, so this only covers text.
// Copied from cloudwatch-logs-axi, where seven review rounds shaped it.

const RULES: [RegExp, string][] = [
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "<jwt>"],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 <token>"],
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "<email>"],
  // Israeli mobile and landline numbers, local or +972 form.
  [/(?<![\d-])(?:\+972[-\s.]?|0)(?:[23489]|5\d|7\d)[-\s.]?\d{3}[-\s.]?\d{4}(?![\d-])/g, "<phone>"],
  // International numbers (+1 212 555 0100, +44 20 7946 0958): a plus, a country code, then 7+ digits.
  // E.164 numbers have 10 to 15 digits in all, so shorter plus-prefixed counts stay.
  [/(?<![\w+])\+\d(?:[-\s().]*\d){9,14}(?!\d)/g, "<phone>"],
  // AWS access key ids.
  [/\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b/g, "<aws-key-id>"],
  // 9-digit Israeli ID numbers (teudat zehut), not part of a longer number, a decimal or a time.
  [/(?<![\w.])\d{9}(?!\w|\.\d)/g, "<id-number>"],
  // IPv4 addresses (client IPs are personal data).
  // Not after a letter or a dot, so version strings like v20.11.1.0 stay.
  [/(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]\d|\.\d)/g, "<ip>"],
];

// Card numbers: 15 or 16 digits (spaces or dashes allowed) that pass the Luhn check, so epoch
// milliseconds, order numbers and other long ids stay readable.
const CARD = /(?<![\w.])\d(?:[ -]?\d){14,15}(?![\w.]\d)/g;
function luhn(digits: string): boolean {
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}

// Key names are compared lowercased with `_`, `-` and `.` removed: home_address = homeAddress = home.address.
// Whole normalized key names, or names that END in a sensitive word: access_token and userPassword are
// caught, tokenCount, customer_passengers and className are not.
const SECRET_KEY = /^(pass|passwd|passphrase|auth|authorization|authheader|cookie|setcookie|session|sessionid|sessiontoken|sid|credential|credentials|signature)$|(pass|pwd|passwd|password|passphrase|secret|secretkey|token|apikey|apikeyid|privatekey|accesskey|accesskeyid|clientsecret|signingkey|encryptionkey|masterkey|authkey|sessionkey|sessionid|cookie)$/;

const normKey = (k: string) => k.toLowerCase().replace(/[_.-]/g, "");

// `key=value`, `key: value`, `"key": "value"` and `{'key': 'value'}` in plain text, logfmt and JSON-in-text.
// The key is judged by the same rule as JSON field names (SECRET_KEY), so private_key=... is hidden and
// tokenCount=5 or passive=true stay.
// An unquoted value runs across spaces until the next `key=` / `key:`, so `password: hunter 2` hides all of it.
const KEY_VALUE = /(["']?)\b([A-Za-z_][\w.-]*)\1(\s*[=:]\s*)("[^"]*"|'[^']*'|(?:Bearer|Basic|Token)\s+\S+|[^\s&,;}]+(?:[ \t]+(?![\w.-]+\s*[=:])[^\s&,;}]+)*)/g;
// Credentials inside URLs: postgres://user:secret@host -> postgres://user:<secret>@host.
const URL_CREDENTIALS = /(\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:)[^\s/@]+@/gi;

export function redactText(text: string): string {
  let out = text
    .replace(URL_CREDENTIALS, "$1<secret>@")
    .replace(KEY_VALUE, (m, q: string, key: string, sep: string) => (SECRET_KEY.test(normKey(key)) ? `${q}${key}${q}${sep}<secret>` : m));
  for (const [re, repl] of RULES) out = out.replace(re, repl);
  return out.replace(CARD, (m) => (luhn(m.replace(/\D/g, "")) ? "<card>" : m));
}

