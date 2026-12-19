# Changelog

All notable changes to `paymos_webhook` (`bazel-paymos`) are documented in this file.

## [1.0.0] - 2026-12-19

### Added
- Initial Bazel Central Registry release of `paymos_webhook` (pure C++17/C++20, zero runtime dependencies, `rules_cc` only).
- Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, volatile state wiping, and branchless constant-time comparison.
- Locked API origin validator (`https://api.paymos.io`, explicit loopback-only HTTP test opt-in), strict credential pair validation, RFC 3986 query canonicalization, 6-pass percent-decoded path & route-vs-role/env isolation, and canonical `HMAC-SHA256` request signing.
- Fail-closed `X-Webhook-Signature` verification with RFC 9110 header extraction (rejecting duplicate and alias headers), branchless constant-time evaluation across primary + rotated previous `whsec_*` secrets, and `0..86400s` replay tolerance.
- Strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), canonical domain catalog (4 stablecoins + separate gold-backed `XAUT`, 13 deposit vs 11 withdrawal/channel networks, 45 ISO 4217 fiats, 9 invoice statuses, 18 webhook events), and wire payload builders for invoices, cancellations, confirm-payment, payment channels, refunds, and withdrawals.
- Strictly linear `O(N)` fail-closed secret redactor (`RedactSecrets`, `RedactAndTruncate`) defeating Pass-0 blinding, adjacent/mixed schemes, quoted/colon credentials, Base64 JSON padding, unbounded leading-zero `\u{000...HEX}`, and `v1=` hex digests.
- Zero-dependency RFC 9457 `ProblemDetails` builder, strict parser, security header helper, and single-line formatter.
- Full pinned 20/20 conformance test suite (`tests/fixtures/contract.json`), Bazel `examples/bcr_smoke` consumer test module, BCR templates (`bcr/metadata.json`, `bcr/source.json`, `bcr/presubmit.yml`), and GitHub Actions CI matrix.
