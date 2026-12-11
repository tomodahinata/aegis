# @aegiskit/dast

## 0.0.7

### Patch Changes

- Updated dependencies [b95e54c]
- Updated dependencies [6a24baa]
  - @aegiskit/scanner@0.7.0

## 0.0.6

### Patch Changes

- Updated dependencies [5273bc0]
  - @aegiskit/scanner@0.6.0

## 0.0.5

### Patch Changes

- Updated dependencies [0aeafa1]
  - @aegiskit/scanner@0.5.0

## 0.0.4

### Patch Changes

- 25aa26e: - `probe --dry-run` no longer reports findings. It used to evaluate probes against a placeholder response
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

- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
  - @aegiskit/scanner@0.4.0

## 0.0.3

### Patch Changes

- Updated dependencies [ea67c99]
- Updated dependencies [97ecfbc]
- Updated dependencies [330c373]
  - @aegiskit/scanner@0.3.0

## 0.0.2

### Patch Changes

- Updated dependencies [06a14c8]
- Updated dependencies [430bb72]
  - @aegiskit/scanner@0.2.0

## 0.0.1

### Patch Changes

- Updated dependencies [c456706]
- Updated dependencies [20e9e2a]
- Updated dependencies [7724da1]
- Updated dependencies [42a3b97]
  - @aegiskit/scanner@0.1.0
