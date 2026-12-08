---
'@aegiskit/dast': patch
---

- `probe --dry-run` no longer reports findings. It used to evaluate probes against a placeholder response
  and could report findings for requests it never sent.
- Findings no longer leak tokens carried in a target URL. Query-string and fragment credentials
  (`?access_token=`, a signed URL's `?token=`, OAuth `?code=`, `#access_token=`) are masked in the route,
  message, evidence and HTTP exchange before anything is written to JSON or SARIF, custom probes included.
- Evidence redaction also masks Supabase secret keys and session cookies, fine-grained GitHub tokens, and
  OpenAI / Anthropic keys. The credentials of the identities you configure are masked by value where a
  response echoes them back as sent, URL-decoded (cookies), or without the auth scheme (headers); values under
  8 characters are skipped.
- Route discovery skips a `route.*` file that is, or links to, a FIFO or device instead of hanging on it.
- The shared network-safety core (scope confinement, consent gate, budget, gated HTTP client, redaction) is
  now bundled into the package instead of being a separate dependency. The public API and types are
  unchanged.

**Engines:** Node `>=22.0.0` (was `>=24.0.0`).
