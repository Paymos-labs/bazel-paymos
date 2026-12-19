# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos_webhook` (`bazel-paymos`), please disclose it responsibly by emailing **security@paymos.io**.

Please include:

- A clear description of the issue and potential impact.
- Minimal C++ inputs or Bazel configuration details to reproduce the issue.
- The module version/commit, Bazel version, compiler version, and target platform (Linux, macOS, Windows).

Do **not** open a public GitHub issue for undisclosed security vulnerabilities.

## Security Guarantees in This Module

- **Zero external runtime dependencies:** Pure C++17/C++20 standard library only (`rules_cc` build rules only — zero third-party crypto or JSON dependencies). Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and branchless constant-time byte comparison minimize supply-chain exposure.
- **Memory hygiene:** SHA-256 and HMAC-SHA256 states wipe key material and working buffers via volatile memory clearing on `Finalize()` and destruction.
- **Locked API origin & strict route isolation:** Merchant API requests are locked to `https://api.paymos.io` (with explicit opt-in loopback HTTP strictly for `127.0.0.1`, `localhost`, and `[::1]` test stubs). Request signing enforces route-vs-role and Live-vs-Test isolation across both raw paths and up to 6 percent-decoding passes, refusing unsigned `/v1/time*` routes, matrix parameters (`;`), dot traversal, widget tokens (`wgt_*`), and Live/Test mismatches.
- **Fail-closed webhook verification:** `paymos::VerifyWebhook` and `paymos::VerifyWebhookHeaders` enforce RFC 9110 header name validation, reject duplicate and unauthorized alias headers, strictly parse `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`), compare all `(secret, v1)` pairs in branchless constant time across primary and rotated previous `whsec_*` secrets, enforce `0..86400s` replay tolerance (allowing `0`), and report uniform failures without leaking verification oracles.
- **Strictly linear `O(N)` fail-closed secret redaction:** `paymos::RedactSecrets` defeats Pass-0 blinding, multi-layer escape/percent encoding (bounded at 6 passes with fail-closed fallback), adjacent/mixed auth schemes, quoted and colon-separated credentials, Base64 padding in JSON, and `v1=` hex digests without regex backtracking.
- **RFC 9457 error hygiene:** `paymos::BuildProblemDetailsJson` and `paymos::ParseProblemDetailsJson` sanitize all text fields, emit mandatory security headers (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), and never leak raw exception text or credentials.
