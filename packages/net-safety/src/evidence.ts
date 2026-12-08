/**
 * Capture an HTTP response for probe/replay logic, and redact secrets before any of it is surfaced
 * into a report, a log line, or an agent-visible payload. Anything built here can be committed,
 * uploaded to CI/SARIF, or returned to a coding agent, so it must never carry a session cookie,
 * bearer token, or API key the traffic happened to contain (never echo secrets; fail secure).
 *
 * Runtime-agnostic: Web Streams + `TextDecoder`, available on Node, Edge, and the browser — no
 * `node:` import, keeping this portable for every consumer of `@aegiskit/net-safety`.
 */

export const DEFAULT_BODY_CAP = 2048;

export interface CapturedResponse {
  readonly status: number;
  /** Lower-cased single-value headers, for probe logic. */
  readonly headers: ReadonlyMap<string, string>;
  /** Raw `Set-Cookie` lines (the cookie-flags probe inspects attributes, not values). */
  readonly setCookies: readonly string[];
  /** A captured 3xx `Location` — captured, never followed (manual redirect). */
  readonly location?: string;
  readonly contentType?: string;
  /** Body capped at the byte limit (raw here; redacted when surfaced). */
  readonly body: string;
  readonly truncated: boolean;
  readonly elapsedMs: number;
}

/**
 * Read a response body bounded to `cap` characters. Streams chunk-by-chunk and stops as soon as the
 * cap is exceeded, so a hostile or oversized body (even within the per-request timeout) can never be
 * buffered unboundedly into memory (OOM). Runtime-agnostic: Web Streams + TextDecoder, available on
 * Node, Edge, and the browser (no `node:` import — keeps the primitive portable).
 */
async function readBoundedBody(
  response: Response,
  cap: number,
): Promise<{ body: string; truncated: boolean }> {
  const stream = response.body;
  if (!stream) {
    const text = await response.text().catch(() => '');
    return { body: text.slice(0, cap), truncated: text.length > cap };
  }
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let body = '';
  let truncated = false;
  try {
    while (body.length <= cap) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      body += decoder.decode(value, { stream: true });
      if (body.length > cap) {
        truncated = true;
        break;
      }
    }
  } catch {
    // A partial body is still useful evidence; treat a read error like end-of-stream.
  } finally {
    await reader.cancel().catch(() => {});
  }
  return { body: body.slice(0, cap), truncated };
}

export async function captureResponse(
  response: Response,
  elapsedMs: number,
  cap: number = DEFAULT_BODY_CAP,
): Promise<CapturedResponse> {
  const headers = new Map<string, string>();
  response.headers.forEach((value, key) => {
    headers.set(key.toLowerCase(), value);
  });
  const setCookies =
    typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  const { body, truncated } = await readBoundedBody(response, cap);
  const location = headers.get('location');
  const contentType = headers.get('content-type');
  return {
    status: response.status,
    headers,
    setCookies,
    body,
    truncated,
    elapsedMs,
    ...(location !== undefined ? { location } : {}),
    ...(contentType !== undefined ? { contentType } : {}),
  };
}

const REDACTED = '[REDACTED]';

// Shapes that are secrets regardless of context — masked before any text is surfaced. No pattern nests a
// quantifier; the text is bounded upstream (response bodies are capped at capture).
const SECRET_PATTERNS: readonly RegExp[] = [
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}/g, // JWT
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}\b/gi, // Stripe-style
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, // GitHub token
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g, // GitHub fine-grained PAT
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, // Slack token
  /\bsb_secret_[A-Za-z0-9_-]{16,}/g, // Supabase secret API key
  // @supabase/ssr session cookie value: base64 JSON with no dots, so the JWT shape misses it.
  /\bbase64-eyJ[A-Za-z0-9+/=_-]{16,}/g,
  /\bsk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{16,}/g, // OpenAI project/service/admin, Anthropic keys
  /\bsk-[A-Za-z0-9]{32,}/g, // legacy OpenAI key; long enough to spare `sk-` CSS class names
  /\b[A-Fa-f0-9]{40,}\b/g, // long hex (HMACs, session ids)
];

// The @supabase/ssr auth cookie, recognised by NAME: a large session is chunked into `.0`, `.1`, …, and
// only the first chunk carries the `base64-eyJ` prefix. The project ref is bounded, keeping this linear.
const SUPABASE_AUTH_COOKIE = /\b(sb-[A-Za-z0-9]{1,63}-auth-token(?:\.\d{1,3})?=)[^;\s"'&,]+/g;

// A `name=value` pair of a URL query or fragment, a form-encoded body, or a cookie string. Neither class
// can cross a pair boundary (`?`, `&`, `#`, `;`, whitespace, quotes), so each pair is scanned once and the
// pass is linear. A value also stops at `?`, so a credential nested in another parameter
// (`?next=/cb?token=…`) is still reached.
const PARAM_PAIR = /(^|[?&#]|;\s*)([^=&?#;\s"'<>]+)=([^&?#;\s"'<>]*)/g;

// Opaque credentials (signed-URL tokens, OAuth codes, API keys) have no recognisable shape, so the
// parameter NAME is the only signal. Over-masking a benign value costs nothing; leaking a token does.
const SENSITIVE_PARAM_NAMES: ReadonlySet<string> = new Set([
  'auth',
  'authorization',
  'code',
  'connect.sid',
  'jwt',
  'key',
  'otp',
  'pass',
  'pwd',
  'sid',
  'sig',
]);
const SENSITIVE_PARAM_PARTS: readonly string[] = [
  'token',
  'secret',
  'password',
  'passwd',
  'signature',
  'credential',
  'session',
  'apikey',
  'accesskey',
  '_key',
  '-key',
  'csrf',
  'xsrf',
];

function isSensitiveParam(rawName: string): boolean {
  let name = rawName;
  try {
    name = decodeURIComponent(rawName);
  } catch {
    // A malformed escape is matched as written — never a reason to skip the check.
  }
  const lower = name.toLowerCase();
  return (
    SENSITIVE_PARAM_NAMES.has(lower) || SENSITIVE_PARAM_PARTS.some((part) => lower.includes(part))
  );
}

function maskSensitiveParams(text: string): string {
  return text.replace(PARAM_PAIR, (pair: string, lead: string, name: string, value: string) =>
    value !== '' && isSensitiveParam(name) ? `${lead}${name}=${REDACTED}` : pair,
  );
}

/**
 * Mask anything that looks like a credential: clear secret shapes, the Supabase auth cookie by name, and
 * the value of any credential-named parameter (URL query or fragment, form-encoded body, cookie string).
 * Conservative about what it keeps — a value is masked whenever its shape or its name marks it secret.
 */
export function redactSecrets(text: string): string {
  let out = text;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, REDACTED);
  }
  out = out.replace(SUPABASE_AUTH_COOKIE, `$1${REDACTED}`);
  return maskSensitiveParams(out);
}

// Below this length a value is too likely to occur in unrelated text to be masked by value.
const MIN_KNOWN_SECRET_LENGTH = 8;

/**
 * Mask each literal occurrence of a secret the caller already KNOWS (e.g. the credentials a scan runs
 * with), whatever its shape. Literal split/join — never a RegExp built from the value — and longest
 * first, so a secret that contains a shorter one is masked whole. Values shorter than
 * `MIN_KNOWN_SECRET_LENGTH` are skipped: masking `dark` would corrupt unrelated text, not protect it.
 */
export function redactKnownSecrets(text: string, secrets: readonly string[]): string {
  const ordered = [...new Set(secrets)]
    .filter((secret) => secret.length >= MIN_KNOWN_SECRET_LENGTH)
    .sort((a, b) => b.length - a.length);
  let out = text;
  for (const secret of ordered) {
    out = out.split(secret).join(REDACTED);
  }
  return out;
}

const SENSITIVE_HEADERS: ReadonlySet<string> = new Set([
  'set-cookie',
  'cookie',
  'authorization',
  'proxy-authorization',
  'x-csrf-token',
  'x-xsrf-token',
  'x-aegis-signature',
]);

/** Redact a header value: sensitive headers are fully masked; others have secret substrings masked. */
export function redactHeaderValue(name: string, value: string): string {
  return SENSITIVE_HEADERS.has(name.toLowerCase()) ? REDACTED : redactSecrets(value);
}
