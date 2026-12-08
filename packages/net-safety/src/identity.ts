/**
 * An authenticated principal and how it proves itself on the wire. This is the shared seam between
 * `@aegiskit/dast` (which probes AS an identity to confirm authz/IDOR gaps) and `@aegiskit/capture`
 * (which extracts an identity from a live browser session and replays as it). Keeping the type here —
 * not inside either consumer — is what lets a captured session flow straight into the probe engine.
 *
 * The auth material is carried by reference here; consumers that hold it long-term (e.g. capture's
 * vault) are responsible for its lifetime and redaction. This module defines the SHAPE only.
 */

export type IdentityAuth =
  | { readonly kind: 'cookie'; readonly cookie: string }
  | { readonly kind: 'bearer'; readonly token: string }
  | { readonly kind: 'header'; readonly name: string; readonly value: string };

export interface Identity {
  readonly label: string;
  readonly auth: IdentityAuth;
  /** Object URLs (paths) this identity legitimately owns — IDOR probe targets. */
  readonly ownsObjectAt?: readonly string[];
}

export interface IdentityConfig {
  /** ≥2 distinct principals for IDOR; ≥1 for auth-required. */
  readonly identities: readonly Identity[];
  /** Route patterns that SHOULD require authentication (operator-marked). */
  readonly protectedPaths?: readonly string[];
}

/**
 * Resolve an identity's auth to the request headers that assert it. The single authority for turning
 * `IdentityAuth` into wire headers, reused by both the probe engine and the capture replay layer so
 * the two attach credentials identically.
 */
export function authHeaders(identity: Identity): Record<string, string> {
  switch (identity.auth.kind) {
    case 'cookie':
      return { cookie: identity.auth.cookie };
    case 'bearer':
      return { authorization: `Bearer ${identity.auth.token}` };
    case 'header':
      return { [identity.auth.name]: identity.auth.value };
  }
}

/** The value of one `name=value` cookie pair (the whole piece when it has no `=`), trimmed. */
function cookieValue(pair: string): string {
  const eq = pair.indexOf('=');
  return (eq === -1 ? pair : pair.slice(eq + 1)).trim();
}

/** `value` URL-decoded, as server frameworks parse a cookie; unchanged when an escape is malformed. */
function urlDecoded(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * The secret values an identity puts on the wire, so a consumer can mask them BY VALUE wherever they
 * might be echoed back (a debug route, an error page) — opaque session ids have no shape to match. An
 * app echoes what its framework parsed, not only the bytes sent, so this includes, for a cookie identity,
 * each cookie's value as sent and URL-decoded, and, for a header, the part after an auth scheme.
 */
export function credentialValues(identity: Identity): string[] {
  const values = new Set(valuesOf(identity.auth));
  values.delete('');
  return [...values];
}

function valuesOf(auth: IdentityAuth): string[] {
  switch (auth.kind) {
    case 'cookie':
      return [
        auth.cookie,
        ...auth.cookie
          .split(';')
          .map(cookieValue)
          .flatMap((value) => [value, urlDecoded(value)]),
      ];
    case 'bearer':
      return [auth.token];
    case 'header':
      return [auth.value, auth.value.replace(/^\S+\s+/, '')];
  }
}
