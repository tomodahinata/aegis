---
'@aegiskit/scanner': minor
---

Portable, code-scanning-friendly SARIF and JSON output.

- `toSarif(result, { srcRoot, scanRoot, toolVersion })`: with a source root (the CLI passes the repository
  root), result locations become `%SRCROOT%`-relative URIs, so GitHub code scanning links them to
  repository files. The run records the source root once, as the absolute `file://` URI in
  `run.originalUriBaseIds`. Called without options, the output is unchanged.
- With options, SARIF results carry `partialFingerprints["aegisFingerprint/v2"]` in place of the previous
  `aegisFingerprint` key, plus `properties.aegisFingerprint` (the same class fingerprint the baseline and the
  MCP server use). GitHub code scanning may re-key existing alerts once.
- The v2 fingerprint uses the file's path from the source root, so it is the same on every runner, and it
  is unique within a run. Results with the same rule, file and evidence (two `grant select on … to anon`
  statements on different tables) are numbered by their order in the file, so adding one above existing ones
  renumbers those below it.
- Rules carry `help` text and Markdown, `security` tags and a `security-severity` taken from rule metadata;
  the driver reports its `version`.
- JSON output gains, additively, `findings[].fingerprint` (when a scan root is given) and a top-level
  `tool: { name, version }`. Existing fields are unchanged.
- `docsUrlFor()` links to a per-rule anchor in `docs/coverage.md` instead of the top of the page.

**Engines:** Node `>=22.0.0` (was `>=24.0.0`).
