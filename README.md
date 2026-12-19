# `paymos_webhook` — Paymos Zero-Dependency C++17/C++20 Module for Bazel Central Registry

Zero-dependency C++17/C++20 [Bazel Central Registry](https://registry.bazel.build) module (`paymos_webhook`) for [Paymos](https://paymos.io) Merchant API HMAC-SHA256 request signing, fail-closed `X-Webhook-Signature` verification, strict Hosted Checkout URL allowlisting, canonical payload building, linear-time secret redaction, and RFC 9457 `ProblemDetails` handling.

Depends only on official `rules_cc` — zero third-party cryptographic, HTTP, or JSON runtime dependencies. Compiles cleanly under `-Wall -Wextra -Werror` (GCC and Clang), `/W4 /WX` (MSVC), C++17 and C++20, AddressSanitizer/UndefinedBehaviorSanitizer, and `-fno-exceptions -fno-rtti`.

## Key Features

- **Zero external runtime dependencies:** Pure C++17/C++20 standard library only (`rules_cc` build rules only — no OpenSSL, no BoringSSL, no libcurl, no third-party JSON parser).
- **Self-contained cryptography:** FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, volatile state wiping on finalization and destruction, and branchless constant-time byte comparison.
- **Canonical Paymos Merchant API v1 contract:**
  - Single locked API host `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`), with explicit loopback-only HTTP opt-in (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`) for local test stubs.
  - Request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp: {unix}`) with RFC 3986 encode-before-sort query canonicalization and empty-body hash semantics (`""` when the body is empty).
  - Centralized route-vs-role and environment isolation across both raw lowercase paths and up to 6 percent-decoding passes: refuses unsigned `/v1/time*`, isolates `rk_*` vs `pk_*` vs `*_test_*`, and rejects matrix parameters (`;`, `%3B`, `%253B`), dot traversal (`..`), backslashes, widget tokens (`wgt_*`), and Live/Test mismatches.
- **Fail-closed webhook verification (`X-Webhook-Signature`):**
  - RFC 9110 header name validation rejecting duplicate `X-Webhook-Signature` headers and unauthorized alias headers.
  - Strict `t={unix},v1={64-lower-hex}[,v1=...]` parsing (`t > 0`, 64-lowercase-hex `v1`), branchless constant-time comparison across all `(secret, v1)` pairs with primary and optional rotated `previous_secret` (`whsec_*`), and `0..86400s` replay tolerance (allowing `0`).
- **Hosted Checkout URL allowlist & wire payload builders:**
  - Strict allowlist accepting only lowercase `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (`1..128` identifier characters, rejecting embedded key prefixes, uppercase hosts, `@`, ports, trailing dots, `?`, `#`, `%`, `..`, `\`, controls, and non-ASCII).
  - Validated RFC 8259 JSON payload builders for `POST /v1/invoices` (strict 8-field allowlist, `external_order_id` `1..128`), `POST /v1/invoices/{id}/cancel` (`{"reason":"..."}` `1..500`), `POST /v1/invoices/{id}/confirm-payment`, `POST /v1/payment-channels` (`project_id` + `external_id` only), `POST /v1/refunds` (server-calculated amount), and `POST /v1/withdrawals` (full token decimals `>2dp`, rejecting deposit-only `NEAR` and `SUI`).
- **Strictly linear `O(N)` fail-closed secret redactor:**
  - Zero-regex `RedactSecrets` and UTF-8-safe `RedactAndTruncate` defeating Pass-0 blinding, 6-pass bounded multi-layer escape decoding, unbounded leading-zero `\u{000...HEX}`, adjacent/mixed auth schemes, quoted and colon-separated credentials, Base64 `=`/`==` padding in JSON, literal `%XX` inside printable-ASCII secrets, underscore-preceded secrets and `webhook_v1=`, and truncated/quoted `v1=` hex digests, while preserving RFC 9110 challenge parameters (`Basic realm="Paymos"`) and plain error prose.
- **RFC 9457 `ProblemDetails`:**
  - Zero-dependency builder, strict parser, mandatory security headers (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), and single-line log formatter.

## About Paymos

[Paymos](https://paymos.io) is a **custodial** crypto payment processor with unified double-entry merchant balances per asset:

- **Incoming processing fee:** **1.0%** standard per settled incoming transfer (floored/rounded down; configurable 0–100% payer pass-through), reduced down to **0.3%** on request for high-volume merchants — see [Paymos Pricing](https://paymos.io/pricing).
- **Withdrawals:** **0%** Paymos withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **5 Supported Assets:** **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places)**.
- **13 Deposit Networks & 11 Withdrawal / Payment Channel Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` (deposit-only), `SUI` (deposit-only), and `PLASMA` — see [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies).
- **45 ISO 4217 Fiat Currencies:** `0` decimals (`JPY`, `KRW`, `VND`, `CLP`), `3` decimals (`BHD`, `KWD`), and `2` decimals for the remaining 39 supported currencies.

## Installation (Bzlmod)

Add `paymos_webhook` to your `MODULE.bazel`:

```starlark
bazel_dep(name = "paymos_webhook", version = "1.0.0")
```

Depend on `@paymos_webhook//:paymos_webhook` in your `BUILD.bazel`:

```starlark
load("@rules_cc//cc:defs.bzl", "cc_binary")

cc_binary(
    name = "billing_service",
    srcs = ["main.cc"],
    deps = ["@paymos_webhook//:paymos_webhook"],
)
```

Include the public header in your C++17 or C++20 source files:

```cpp
#include "paymos/paymos.h"
```

## Quick Start

### 1. Verify Incoming Webhooks (`X-Webhook-Signature`)

```cpp
#include "paymos/paymos.h"

paymos::WebhookVerifyOptions opts;
opts.now_timestamp = unix_now;
opts.tolerance_seconds = paymos::kDefaultWebhookToleranceSeconds; // 300s (0..86400s)
opts.previous_secret = previous_webhook_secret; // optional zero-downtime rotation

const auto verified = paymos::VerifyWebhookHeaders(raw_body, request_headers, active_webhook_secret, opts);
if (!verified.valid) {
    paymos::ProblemDetails problem;
    problem.title = "Unauthorized";
    problem.status = 401;
    problem.detail = "Invalid webhook signature.";
    problem.code = "invalid_webhook_signature";
    const auto headers = paymos::ProblemDetailsResponseHeaders();
    const std::string body = paymos::BuildProblemDetailsJson(problem);
    // Return HTTP 401 with `headers` and `body`
}
```

### 2. Build Payloads & Sign Merchant API Requests (`https://api.paymos.io`)

```cpp
#include "paymos/paymos.h"

paymos::CreateInvoiceRequest req;
req.project_id = "prj_1";
req.amount = "47.00";
req.currency = "USD";
req.external_order_id = "order-001";
req.products.push_back({"Studio Pro", "One-month access", 2, "24.50"});

std::string body;
std::string err;
if (!paymos::BuildCreateInvoiceJson(req, body, err)) {
    // handle validation error
}

paymos::SignedHeaders signed_hdrs;
if (paymos::SignRequest("POST", paymos::kPathInvoices, "", body,
                        unix_now, api_key, api_secret, signed_hdrs, err)) {
    // Send HTTPS POST to https://api.paymos.io/v1/invoices with:
    //   Authorization:       signed_hdrs.authorization
    //   X-Request-Timestamp: signed_hdrs.request_timestamp
    //   Content-Type:        application/json
}
```

For body-less signed requests (such as `GET /v1/invoices` or `POST /v1/payment-channels/{id}/block`), `body_hash` in the canonical 5-line string `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}` is the empty string `""` (never `sha256("")`). `GET /v1/time` is an unsigned anonymous endpoint and is intentionally rejected by `SignRequest`.

### 3. Validate Hosted Checkout URLs, Domain Catalog & Redact Logs

```cpp
#include "paymos/paymos.h"

if (auto invoice_id = paymos::ExtractCheckoutInvoiceId(payment_url)) {
    // Verified https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}
}

paymos::IsStablecoin("USDT");          // true  (2 decimals)
paymos::IsGoldBackedAsset("XAUT");     // true  (6 decimals; not a stablecoin)
paymos::IsDepositNetwork("NEAR");      // true
paymos::IsWithdrawalNetwork("NEAR");   // false (NEAR and SUI are deposit-only)
paymos::IsKnownWebhookEvent("invoice.paid"); // true
paymos::FiatMinorUnits("JPY");         // 0
paymos::FiatMinorUnits("KWD");         // 3

const std::string safe_log = paymos::RedactSecrets(raw_diagnostic_line);
```

## Building & Running Tests

```bash
# Run the full test suite (including all 20/20 contract.json conformance vectors)
bazel test //...

# Verify C++20 compilation
bazel test --cxxopt=-std=c++20 //...

# Run with AddressSanitizer + UndefinedBehaviorSanitizer
bazel test --config=asan //...

# Run the BCR consumer smoke test module
(cd examples/bcr_smoke && bazel test //...)
```

## Documentation & Links

- [Paymos Home](https://paymos.io)
- [Paymos Pricing](https://paymos.io/pricing)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [Merchant MCP](https://paymos.io/docs/mcp)
- [API Error Codes](https://paymos.io/docs/errors/codes)
- [Terms of Service](https://paymos.io/terms)
- [Privacy Policy](https://paymos.io/privacy)

## Security & License

- Security policy & responsible disclosure: [SECURITY.md](SECURITY.md) (`security@paymos.io`).
- Maintainer: Alex Volkov (`alex@paymos.io`, `@paymos-dev`), Paymos Labs.
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs.
