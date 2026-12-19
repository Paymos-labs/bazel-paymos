#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace paymos {

// ---------------------------------------------------------------------------
// Canonical Paymos Wire Constants
// ---------------------------------------------------------------------------

inline constexpr std::string_view kVersion = "1.0.0";
inline constexpr std::string_view kUserAgent = "paymos-bazel/1.0.0";

//! Single shared Paymos Merchant API host for both Production and Sandbox.
//! Environment is selected strictly by the API key prefix (pk_live_* / rk_live_*
//! vs pk_test_* / rk_test_*) and /v1/sandbox/... routes on this same host.
inline constexpr std::string_view kApiBaseUrl = "https://api.paymos.io";
inline constexpr std::string_view kApiHost = "api.paymos.io";
inline constexpr std::string_view kCheckoutHost = "checkout.paymos.io";
inline constexpr std::string_view kShortCheckoutHost = "pay.paymos.io";
inline constexpr std::string_view kDashboardBaseUrl = "https://app.paymos.io";

inline constexpr std::string_view kAuthorizationHeader = "Authorization";
inline constexpr std::string_view kAuthorizationScheme = "HMAC-SHA256";
inline constexpr std::string_view kRequestTimestampHeader = "X-Request-Timestamp";
inline constexpr std::string_view kWebhookSignatureHeader = "X-Webhook-Signature";
inline constexpr std::string_view kProblemContentType = "application/problem+json; charset=utf-8";
inline constexpr std::string_view kErrorCodesUrl = "https://paymos.io/docs/errors/codes";

// Canonical /v1/... Merchant API paths.
inline constexpr std::string_view kPathSystemTime = "/v1/time";
inline constexpr std::string_view kPathInvoices = "/v1/invoices";
inline constexpr std::string_view kPathPaymentChannels = "/v1/payment-channels";
inline constexpr std::string_view kPathPaymentChannelDeposits = "/v1/payment-channel-deposits";
inline constexpr std::string_view kPathRefunds = "/v1/refunds";
inline constexpr std::string_view kPathWithdrawals = "/v1/withdrawals";
inline constexpr std::string_view kPathBalances = "/v1/balances";

inline constexpr size_t kSha256DigestSize = 32;
inline constexpr size_t kSha256BlockSize = 64;

inline constexpr int64_t kMinWebhookToleranceSeconds = 0;
inline constexpr int64_t kDefaultWebhookToleranceSeconds = 300;
inline constexpr int64_t kMaxWebhookToleranceSeconds = 86400;
inline constexpr int64_t kMaxUnixTimestamp = 999999999999LL;
inline constexpr size_t kMaxDecodePasses = 6;

// ---------------------------------------------------------------------------
// Cryptographic Primitives (Pure C++17/C++20, Zero External Dependencies)
// ---------------------------------------------------------------------------

//! Self-contained FIPS 180-4 / RFC 6234 SHA-256 streaming hasher.
//! Safely reusable after Finalize(): calling Update() or Finalize() again resets to the FIPS 180-4 IV.
class Sha256 {
public:
	Sha256();
	~Sha256();

	Sha256(const Sha256 &) = delete;
	Sha256 &operator=(const Sha256 &) = delete;

	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	void ResetState();
	void Compress(const uint8_t block[kSha256BlockSize]);

	uint32_t state_[8];
	uint8_t block_[kSha256BlockSize];
	size_t block_len_;
	uint64_t total_bytes_;
	bool finalized_;
};

//! Self-contained RFC 2104 HMAC-SHA256 streaming authenticator.
//! Single-use after Finalize(): key material is securely wiped on Finalize() and destruction,
//! and subsequent Update()/Finalize() calls are deterministic no-ops returning a zeroed digest.
class HmacSha256 {
public:
	explicit HmacSha256(std::string_view key);
	~HmacSha256();

	HmacSha256(const HmacSha256 &) = delete;
	HmacSha256 &operator=(const HmacSha256 &) = delete;

	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	Sha256 inner_;
	std::array<uint8_t, kSha256BlockSize> opad_;
	bool finalized_;
};

//! Compute raw 32-byte SHA-256 digest.
[[nodiscard]] std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data);

//! Compute lowercase 64-character hexadecimal SHA-256 digest.
[[nodiscard]] std::string Sha256HexLower(std::string_view data);

//! Compute raw 32-byte HMAC-SHA256 digest.
[[nodiscard]] std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message);

//! Compute lowercase 64-character hexadecimal HMAC-SHA256 digest.
[[nodiscard]] std::string HmacSha256HexLower(std::string_view key, std::string_view message);

//! Encode raw bytes as lowercase hexadecimal.
[[nodiscard]] std::string BytesToHexLower(const uint8_t *data, size_t length);

//! RFC 4648 standard Base64 encoder with '=' padding.
[[nodiscard]] std::string Base64Encode(const uint8_t *data, size_t length);

//! Branchless constant-time comparison of two equal-length byte buffers.
[[nodiscard]] bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length);

//! Branchless constant-time comparison of two strings (returns false when lengths differ).
[[nodiscard]] bool ConstantTimeEquals(std::string_view a, std::string_view b);

// ---------------------------------------------------------------------------
// API Origin Lock, Credentials, Route Isolation & Canonical Request Signing
// ---------------------------------------------------------------------------

enum class KeyRole : uint8_t {
	Payment, //!< pk_live_* / pk_test_*
	Payout,  //!< rk_live_* / rk_test_*
};

enum class KeyEnv : uint8_t {
	Unknown,
	Live,
	Test,
};

struct KeyMetadata {
	KeyRole role = KeyRole::Payment;
	KeyEnv env = KeyEnv::Unknown;
};

struct QueryParam {
	std::string key;
	std::string value;
};

struct HttpHeader {
	std::string name;
	std::string value;
};

struct SignedHeaders {
	std::string authorization;     //!< "HMAC-SHA256 {api_key}:{base64}"
	std::string request_timestamp; //!< "{unix_seconds}" for X-Request-Timestamp
	std::string signature;         //!< Base64 HMAC-SHA256 signature
	std::string body_sha256;       //!< Lowercase hex SHA-256 of body, or "" when body is empty
};

//! Validate and normalize the Paymos Merchant API base URL.
//! Locked strictly to `https://api.paymos.io` (with optional trailing slash).
//! When `allow_loopback_http` is explicitly true (for local test stubs), also allows strictly
//! `http://127.0.0.1:<port>`, `http://localhost:<port>`, and `http://[::1]:<port>` (`1..65535`).
[[nodiscard]] bool ValidateApiBaseUrl(std::string_view base_url, std::string &out_normalized, std::string &out_error,
                                      bool allow_loopback_http = false);

//! Validate a Paymos Merchant API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`).
//! Rejects widget tokens (`wgt_*`), API secrets (`sk_*`), webhook secrets (`whsec_*`),
//! uppercase prefixes, unknown prefixes, whitespace, control characters, and colons.
[[nodiscard]] bool ValidateApiKey(std::string_view api_key, KeyMetadata &out_meta, std::string &out_error);

//! Validate a Paymos Merchant API secret (`sk_live_*` or `sk_test_*`).
//! Rejects API keys, widget tokens, webhook secrets, uppercase prefixes, whitespace, and control characters.
[[nodiscard]] bool ValidateApiSecret(std::string_view api_secret, KeyEnv &out_env, std::string &out_error);

//! Validate an API key and secret pair, enforcing strict Live vs Test environment consistency.
[[nodiscard]] bool ValidateCredentials(std::string_view api_key, std::string_view api_secret, KeyMetadata &out_meta,
                                       std::string &out_error);

//! Validate a Paymos webhook signing secret (`whsec_<printable-ascii>`).
[[nodiscard]] bool ValidateWebhookSecret(std::string_view secret, std::string &out_error);

//! RFC 3986 percent-encoding (uppercase hex for non-unreserved bytes).
[[nodiscard]] std::string Rfc3986Encode(std::string_view input);

//! Build a canonical Paymos query string per contract:
//! RFC 3986 percent-encoding before sorting, sorted keys, sorted repeated values, and a leading '?'
//! when non-empty ("" when params is empty). Rejects embedded credential prefixes and control chars.
[[nodiscard]] bool CanonicalizeQuery(const std::vector<QueryParam> &params, std::string &out_query,
                                     std::string &out_error);

//! Validate and canonicalize an already-formatted query string (`?a=1&b=2` or `a=1&b=2`).
[[nodiscard]] bool CanonicalizeQueryString(std::string_view raw_query, std::string &out_query, std::string &out_error);

//! Validate an API request path against traversal (`..`), matrix params (`;`, `%3B`, `%253B`),
//! backslashes, duplicate slashes, query/fragment delimiters, control characters, malformed `%`,
//! and excessive nested percent-encoding (>6 passes).
[[nodiscard]] bool ValidateRequestPath(std::string_view path, std::string &out_error);

//! Return true iff the raw or multi-pass percent-decoded lowercase path targets `/v1/time*`.
[[nodiscard]] bool IsUnsignedRoute(std::string_view path);

//! Enforce Paymos route-vs-role and environment isolation across BOTH raw lowercase path AND
//! up to 6 passes of percent decoding:
//! - Refuses `/v1/time*` (unsigned anonymous endpoint)
//! - Isolates `/v1/balances*` and `/v1/withdrawals*` to Payout keys (`rk_*`)
//! - Isolates `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`,
//!   and `/v1/refunds*` to Payment keys (`pk_*`)
//! - Isolates `/v1/sandbox/*` to Test keys (`*_test_*`) with matching role (`rk_test_*` vs `pk_test_*`).
[[nodiscard]] bool ValidateKeyForRoute(const KeyMetadata &meta, std::string_view path, std::string &out_error);

//! Compute canonical Paymos Merchant API HMAC-SHA256 request headers:
//!   Canonical string: {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
//!   where body_hash is lowercase hex SHA-256 of UTF-8 body bytes, or "" when body is empty.
//! Enforces full credential, path, route-vs-role/env, query, and secret-in-URL checks.
[[nodiscard]] bool SignRequest(std::string_view method, std::string_view path, std::string_view query,
                               std::string_view body, int64_t timestamp, std::string_view api_key,
                               std::string_view api_secret, SignedHeaders &out_headers, std::string &out_error);

// ---------------------------------------------------------------------------
// Webhook Verification & Signing (`X-Webhook-Signature`)
// ---------------------------------------------------------------------------

struct WebhookVerifyOptions {
	int64_t now_timestamp = 0;
	int64_t tolerance_seconds = kDefaultWebhookToleranceSeconds; //!< Symmetric window in 0..86400s (0 allowed)
	std::optional<int64_t> max_future_skew_seconds = std::nullopt; //!< Optional tighter future skew (0..86400s)
	std::string_view previous_secret = {};                         //!< Optional rotated previous whsec_* secret
};

struct WebhookVerifyResult {
	bool valid = false;
	int64_t timestamp = 0;
	std::string error; //!< Uniform fail-closed error on failure (no oracle leakage)
};

//! Validate an HTTP header name against the RFC 9110 token grammar.
[[nodiscard]] bool IsValidRfc9110HeaderName(std::string_view name);

//! Strictly extract `X-Webhook-Signature` from HTTP request headers.
//! Validates every header name against RFC 9110, rejects duplicate `X-Webhook-Signature`
//! headers, and rejects unauthorized Paymos alias headers.
[[nodiscard]] bool ExtractWebhookSignatureHeader(const std::vector<HttpHeader> &headers, std::string &out_signature,
                                                 std::string &out_error);

//! Verify a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
//! Signed payload is `{t}.{raw_body}`.
//! Fail-closed: rejects duplicate `t=`, non-64-lower-hex `v1`, unknown keys, whitespace or
//! empty segments, non-positive/leading-zero/overflow timestamps, replay tolerance outside
//! `0..86400s` (allowing `0`), invalid `whsec_*` secrets, or HMAC mismatch.
//! Always evaluates ALL configured secrets (primary + optional previous_secret) against ALL
//! `v1` digests in branchless constant time without short-circuiting.
[[nodiscard]] bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                                 const WebhookVerifyOptions &options);

//! Detailed variant returning parsed timestamp on success and a uniform fail-closed error on failure.
[[nodiscard]] WebhookVerifyResult VerifyWebhookDetailed(std::string_view raw_body, std::string_view signature_header,
                                                        std::string_view secret, const WebhookVerifyOptions &options);

//! Convenience overload using default 300s replay tolerance.
[[nodiscard]] bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                                 int64_t now_timestamp, std::string_view previous_secret = {});

//! Extract and verify `X-Webhook-Signature` directly from an HTTP header list (enforcing RFC 9110
//! header names, duplicate-header rejection, and alias-header rejection).
[[nodiscard]] WebhookVerifyResult VerifyWebhookHeaders(std::string_view raw_body,
                                                       const std::vector<HttpHeader> &headers, std::string_view secret,
                                                       const WebhookVerifyOptions &options);

//! Compute a canonical `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`)
//! for tests or local tooling, optionally appending a secondary rotated signature.
[[nodiscard]] bool SignWebhookHeader(std::string_view secret, int64_t timestamp, std::string_view raw_body,
                                     std::string &out_header, std::string &out_error,
                                     std::string_view secondary_secret = {});

// ---------------------------------------------------------------------------
// Canonical Domain Catalog (Statuses, 18 Events, Assets, Networks, 45 Fiats)
// ---------------------------------------------------------------------------

//! Exact 9 canonical Paymos invoice statuses.
enum class InvoiceStatus : uint8_t {
	AwaitingClient,
	AwaitingPayment,
	Confirming,
	UnderpaidWaiting,
	Paid,
	PaidOver,
	Underpaid,
	Expired,
	Cancelled,
};

inline constexpr std::array<std::string_view, 9> kInvoiceStatuses = {{
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
}};

[[nodiscard]] std::optional<InvoiceStatus> ParseInvoiceStatus(std::string_view status);
[[nodiscard]] std::string_view ToString(InvoiceStatus status);
[[nodiscard]] bool IsValidInvoiceStatus(std::string_view status);
[[nodiscard]] bool IsFinalInvoiceStatus(InvoiceStatus status);
[[nodiscard]] bool IsPaidInvoiceStatus(InvoiceStatus status);

//! Canonical 18 Paymos webhook event types: 9 invoice + 3 payment channel + 6 withdrawal
//! (refunds deliver via withdrawal.* events with type="refund").
inline constexpr std::array<std::string_view, 9> kInvoiceWebhookEvents = {{
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
}};

inline constexpr std::array<std::string_view, 3> kPaymentChannelWebhookEvents = {{
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
}};

inline constexpr std::array<std::string_view, 6> kWithdrawalWebhookEvents = {{
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
}};

inline constexpr std::array<std::string_view, 18> kWebhookEvents = {{
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
}};

[[nodiscard]] bool IsKnownWebhookEvent(std::string_view event_type);

//! Asset classification strictly separating the 4 stablecoins from gold-backed XAUT.
enum class AssetCategory : uint8_t {
	Stablecoin, //!< USDT, USDC, USD1, DAI (2 invoice decimal places)
	GoldBacked, //!< XAUT (6 invoice decimal places)
};

inline constexpr std::array<std::string_view, 4> kStablecoins = {{
    "USDT",
    "USDC",
    "USD1",
    "DAI",
}};

inline constexpr std::array<std::string_view, 1> kGoldBackedAssets = {{
    "XAUT",
}};

//! Exact 13 supported mainnet deposit networks (NEAR and SUI are deposit-only).
inline constexpr std::array<std::string_view, 13> kDepositNetworks = {{
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
}};

//! Exact 11 supported mainnet withdrawal and Payment Channel networks (excludes NEAR and SUI).
inline constexpr std::array<std::string_view, 11> kWithdrawalNetworks = {{
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
}};

inline constexpr std::array<std::string_view, 11> kPaymentChannelNetworks = kWithdrawalNetworks;

inline constexpr std::array<std::string_view, 2> kDepositOnlyNetworks = {{
    "NEAR",
    "SUI",
}};

//! Exact 45 supported ISO 4217 fiat invoicing currencies.
inline constexpr std::array<std::string_view, 45> kFiatCurrencies = {{
    // 0 decimals (4)
    "JPY", "KRW", "VND", "CLP",
    // 3 decimals (2)
    "BHD", "KWD",
    // 2 decimals (39)
    "AED", "ARS", "AUD", "BDT", "BMD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP",
    "GEL", "HKD", "HUF", "IDR", "ILS", "INR", "LKR", "MMK", "MXN", "MYR", "NGN", "NOK", "NZD",
    "PHP", "PKR", "PLN", "RUB", "SAR", "SEK", "SGD", "THB", "TRY", "TWD", "UAH", "USD", "ZAR",
}};

[[nodiscard]] bool IsStablecoin(std::string_view asset);
[[nodiscard]] bool IsGoldBackedAsset(std::string_view asset);
[[nodiscard]] bool IsSupportedAsset(std::string_view asset);
[[nodiscard]] std::optional<AssetCategory> AssetCategoryOf(std::string_view asset);
[[nodiscard]] std::optional<int32_t> AssetDecimals(std::string_view asset);

[[nodiscard]] bool IsDepositNetwork(std::string_view network);
[[nodiscard]] bool IsWithdrawalNetwork(std::string_view network);
[[nodiscard]] bool IsPaymentChannelNetwork(std::string_view network);
[[nodiscard]] bool IsDepositOnlyNetwork(std::string_view network);

//! Return ISO 4217 minor-unit decimal precision for the 45 supported Paymos fiat currencies:
//! 0 for JPY, KRW, VND, CLP; 3 for BHD, KWD; 2 for the remaining 39; std::nullopt otherwise.
[[nodiscard]] std::optional<int32_t> FiatMinorUnits(std::string_view currency);
[[nodiscard]] bool IsSupportedFiatCurrency(std::string_view currency);

//! Return invoice decimal precision for any supported Paymos currency
//! (45 ISO 4217 fiat currencies, 4 stablecoins, or gold-backed XAUT).
[[nodiscard]] std::optional<int32_t> CurrencyDecimals(std::string_view currency);

//! Validate a positive finite decimal amount string against a supported currency's exact decimal precision.
[[nodiscard]] bool ValidateAmount(std::string_view amount, std::string_view currency, std::string &out_error);

//! Validate a positive withdrawal decimal string allowing full token precision (>2dp, up to 18 decimals).
[[nodiscard]] bool ValidateWithdrawalAmount(std::string_view amount, std::string &out_error);

// ---------------------------------------------------------------------------
// Hosted Checkout URL Builder & Strict Validator
// ---------------------------------------------------------------------------

//! Validate a Paymos resource ID (`^[A-Za-z0-9_-]{1,128}$`) while rejecting embedded key prefixes.
[[nodiscard]] bool IsValidResourceId(std::string_view id);

//! Validate a Paymos invoice ID (`1..128` `[A-Za-z0-9_-]` without embedded key prefixes).
[[nodiscard]] bool ValidateInvoiceId(std::string_view invoice_id, std::string &out_error);

//! Validate a Paymos project ID (`prj_[A-Za-z0-9_-]{1,124}` without embedded key prefixes).
[[nodiscard]] bool ValidateProjectId(std::string_view project_id, std::string &out_error);

//! Build canonical Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}` or
//! `https://pay.paymos.io/i/{invoice_id}` when `short_url` is true).
[[nodiscard]] bool BuildCheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error,
                                    bool short_url = false);

//! Strictly validate a Paymos Hosted Checkout URL:
//! Accepts ONLY lowercase `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`
//! where `{id}` matches `^[A-Za-z0-9_-]{1,128}$` without embedded credential prefixes
//! (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), uppercase host/scheme, `@`, ports, trailing dot,
//! query strings, fragments, percent-encoding, traversal, backslashes, controls, or non-ASCII.
[[nodiscard]] bool ValidateCheckoutUrl(std::string_view url, std::string &out_error);

//! Convenience boolean wrapper around ValidateCheckoutUrl.
[[nodiscard]] bool IsValidCheckoutUrl(std::string_view url);

//! Validate a Hosted Checkout URL and extract its invoice ID slice on success.
[[nodiscard]] std::optional<std::string_view> ExtractCheckoutInvoiceId(std::string_view url);

// ---------------------------------------------------------------------------
// Safe JSON Escaping & Wire Payload Builders
// ---------------------------------------------------------------------------

//! Strict 8-field allowlist for POST /v1/invoices.
inline constexpr std::array<std::string_view, 8> kInvoiceCreateAllowedFields = {{
    "project_id",
    "amount",
    "currency",
    "external_order_id",
    "network",
    "customer_fee_percent",
    "client_id",
    "products",
}};

//! Strict 2-field allowlist for POST /v1/payment-channels (NO network field).
inline constexpr std::array<std::string_view, 2> kPaymentChannelCreateAllowedFields = {{
    "project_id",
    "external_id",
}};

//! Strict 3-field allowlist for POST /v1/refunds (amount & destination are server-calculated).
inline constexpr std::array<std::string_view, 3> kRefundCreateAllowedFields = {{
    "invoice_id",
    "mode",
    "external_order_id",
}};

struct InvoiceProductItem {
	std::string title;       //!< Required (1..200 Unicode scalars, no control characters)
	std::string description; //!< Optional (omitted when empty; <= 2000 Unicode scalars)
	int32_t quantity = 1;    //!< Required positive integer (1..INT32_MAX)
	std::string unit_amount; //!< Required non-negative decimal string
};

//! Strict 8-field request model for POST /v1/invoices.
struct CreateInvoiceRequest {
	std::string project_id;                             //!< Required (`prj_<id>`, 1..128 chars)
	std::string amount;                                 //!< Required positive decimal string matching currency decimals
	std::string currency;                               //!< Required (45 fiats, 4 stablecoins, or gold-backed XAUT)
	std::string external_order_id;                      //!< Required (1..128 UTF-16 code units, not wgt_*)
	std::string network;                                //!< Optional deposit network (crypto-priced invoices only)
	std::optional<int32_t> customer_fee_percent;        //!< Optional integer 0..100
	std::string client_id;                              //!< Optional (<= 200 UTF-16 code units)
	std::vector<InvoiceProductItem> products;           //!< Optional (omitted when empty; 1..50 items)
};

//! Strict 2-field request model for POST /v1/payment-channels (ONLY project_id + external_id).
struct CreatePaymentChannelRequest {
	std::string project_id;  //!< Required (`prj_<id>`)
	std::string external_id; //!< Required (1..128 UTF-16 code units, not wgt_*)
};

//! Strict 3-field request model for POST /v1/refunds (server-calculated amount & destination).
struct CreateRefundRequest {
	std::string invoice_id;        //!< Required (`inv_<id>`)
	std::string mode = "full";     //!< Required ("full" or "overpayment")
	std::string external_order_id; //!< Required (1..200 UTF-16 code units, not wgt_*)
};

//! Strict request model for POST /v1/withdrawals (allows >2dp token precision; rejects NEAR/SUI).
struct CreateWithdrawalRequest {
	std::string amount;              //!< Required positive decimal string (up to 18 decimal places)
	std::string currency;            //!< Required (4 stablecoins or gold-backed XAUT)
	std::string network;             //!< Required (11 withdrawal networks; rejects NEAR and SUI)
	std::string destination_address; //!< Required (1..256 non-whitespace printable chars)
	std::string external_order_id;   //!< Required (1..200 UTF-16 code units, not wgt_*)
};

//! Escape a string as an RFC 8259 JSON string literal (including surrounding quotes).
//! Escapes `"`, `\`, all C0 control characters (`\b`, `\f`, `\n`, `\r`, `\t`, `\u00xx`),
//! and UTF-8 U+2028 / U+2029 line/paragraph separators.
[[nodiscard]] std::string EscapeJsonString(std::string_view input);

//! Validate and serialize a strict 8-field RFC 8259 JSON body for `POST /v1/invoices`.
[[nodiscard]] bool BuildCreateInvoiceJson(const CreateInvoiceRequest &request, std::string &out_json,
                                          std::string &out_error);

//! Validate and serialize `{"reason":"..."}` (`1..500` Unicode codepoints) for `POST /v1/invoices/{id}/cancel`.
[[nodiscard]] bool BuildCancelInvoiceJson(std::string_view reason, std::string &out_json, std::string &out_error);

//! Validate and serialize `{"network":"...","currency":"..."}` for `POST /v1/invoices/{id}/confirm-payment`.
[[nodiscard]] bool BuildConfirmPaymentJson(std::string_view network, std::string_view currency, std::string &out_json,
                                           std::string &out_error);

//! Validate and serialize the strict 2-field JSON body (`project_id` + `external_id` ONLY)
//! for `POST /v1/payment-channels`.
[[nodiscard]] bool BuildCreatePaymentChannelJson(const CreatePaymentChannelRequest &request, std::string &out_json,
                                                 std::string &out_error);

//! Validate and serialize the strict 3-field server-calculated JSON body for `POST /v1/refunds`.
[[nodiscard]] bool BuildCreateRefundJson(const CreateRefundRequest &request, std::string &out_json,
                                         std::string &out_error);

//! Validate and serialize a JSON body for `POST /v1/withdrawals` (allows >2dp; rejects NEAR and SUI).
[[nodiscard]] bool BuildCreateWithdrawalJson(const CreateWithdrawalRequest &request, std::string &out_json,
                                             std::string &out_error);

// ---------------------------------------------------------------------------
// Strictly Linear O(N) Fail-Closed Secret Redactor (Zero Regex)
// ---------------------------------------------------------------------------

//! Strip ANSI CSI/OSC/ESC sequences, C0/DEL/C1 controls, U+2028/U+2029, and invalid UTF-8 bytes;
//! normalize CR/LF/TAB to spaces.
[[nodiscard]] std::string ScrubControlChars(std::string_view input);

//! Return a non-sensitive masked credential preview (e.g. "pk_test_****").
[[nodiscard]] std::string MaskKey(std::string_view key);

//! Scrub Paymos credentials, auth schemes (`HMAC-SHA256`, `Bearer`, `Basic`, `Token`), `v1=` hex
//! digests, and multi-layer encoded/escaped secrets in strictly linear O(N) fail-closed time.
//! Defeats Pass-0 blinding, adjacent/mixed schemes, colon/quoted credentials, Base64 `=`/`==` in JSON,
//! unbounded leading-zero `\u{000...HEX}`, literal `%XX` inside printable-ASCII secrets, underscore-
//! preceded secrets & `webhook_v1=`, truncated/quoted `v1=`, and >6-pass nested escape evasion while
//! preserving RFC 9110 challenge params (`Basic realm="Paymos"`) and plain error prose.
[[nodiscard]] std::string RedactSecrets(std::string_view input);

//! Overload accepting additional runtime explicit secrets (redacted across raw, JSON-escaped,
//! RFC 3986 percent-encoded, and multi-pass decoded views with fail-closed post-check).
[[nodiscard]] std::string RedactSecrets(std::string_view input,
                                        const std::vector<std::string_view> &explicit_secrets);

//! Redact secrets, scrub control/ANSI characters, and truncate to at most `max_codepoints` Unicode
//! scalar values without splitting multibyte UTF-8 characters or `[REDACTED]` markers.
[[nodiscard]] std::string RedactAndTruncate(std::string_view input, size_t max_codepoints,
                                            const std::vector<std::string_view> &explicit_secrets = {},
                                            std::string_view ellipsis = "...");

// ---------------------------------------------------------------------------
// RFC 9457 ProblemDetails Builder, Security Headers & Parser
// ---------------------------------------------------------------------------

struct ProblemFieldError {
	std::string code;
	std::string field;
	std::string message;
};

struct ProblemDetails {
	std::string type;
	std::string title;
	int32_t status = 0;
	std::string detail;
	std::string code;
	std::string field;
	std::string instance;
	std::string trace_id;
	std::vector<ProblemFieldError> errors;
};

//! Map HTTP status codes to canonical Paymos error kinds from contract.json.
[[nodiscard]] std::string_view ErrorKindForStatus(int32_t status);

//! Return the mandatory RFC 9457 HTTP response security headers:
//! Content-Type: application/problem+json; charset=utf-8
//! X-Content-Type-Options: nosniff
//! Cache-Control: no-store
[[nodiscard]] std::array<HttpHeader, 3> ProblemDetailsResponseHeaders();

//! Serialize a sanitized RFC 9457 ProblemDetails JSON payload.
//! Defaults `type` to `https://paymos.io/docs/errors/codes#<code>` when `type` is empty and `code`
//! is a safe ASCII identifier (otherwise `about:blank`), and scrubs all text fields.
[[nodiscard]] std::string BuildProblemDetailsJson(const ProblemDetails &problem);

//! Parse an RFC 9457 ProblemDetails JSON response body without external JSON libraries.
//! Scrubs all parsed text fields through RedactSecrets and ScrubControlChars, keeping top-level
//! `detail`/`code`/`field` strictly separate from per-field `errors`.
[[nodiscard]] bool ParseProblemDetailsJson(std::string_view json, int32_t fallback_status,
                                           ProblemDetails &out_problem);

//! Format a concise single-line redacted log summary for a ProblemDetails object.
[[nodiscard]] std::string FormatProblemDetails(const ProblemDetails &problem);

} // namespace paymos
