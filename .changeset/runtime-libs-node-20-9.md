---
'@aegiskit/core': patch
'@aegiskit/next': patch
'@aegiskit/observability': patch
'@aegiskit/store-supabase': patch
'@aegiskit/store-upstash': patch
'@aegiskit/eslint-config': patch
---

Widen `engines.node` from `>=24.0.0` to `>=20.9.0`, the Node floor of Next.js 16, so these libraries install
in any app Next.js itself supports. No code changes.
