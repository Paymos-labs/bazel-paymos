#include "paymos/paymos.h"

#include <iostream>
#include <string>
#include <vector>

int main() {
	// 1. Canonical POST request signing vector (Paymos SDK conformance contract.json)
	paymos::SignedHeaders headers;
	std::string err;
	if (!paymos::SignRequest("POST", paymos::kPathInvoices, "", "{\"amount\":\"10.00\"}", 1700000000LL, "pk_test_key",
	                         "sk_test_secret", headers, err)) {
		std::cerr << "SignRequest failed: " << err << "\n";
		return 1;
	}
	if (headers.signature != "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=") {
		std::cerr << "Unexpected signature: " << headers.signature << "\n";
		return 1;
	}

	// 2. Canonical multi-v1 X-Webhook-Signature verification vector
	const std::string raw_body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
	    "\"data\":{\"invoice_id\":\"inv_123\"}}";
	const std::string sig_header =
	    "t=1700000000,"
	    "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
	    "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	const std::vector<paymos::HttpHeader> req_headers = {
	    {"Content-Type", "application/json"},
	    {std::string(paymos::kWebhookSignatureHeader), sig_header},
	};
	paymos::WebhookVerifyOptions opts;
	opts.now_timestamp = 1700000000LL;
	opts.tolerance_seconds = 300LL;
	const auto verified = paymos::VerifyWebhookHeaders(raw_body, req_headers, "whsec_test_secret", opts);
	if (!verified.valid || verified.timestamp != 1700000000LL) {
		std::cerr << "Webhook verification failed: " << verified.error << "\n";
		return 1;
	}

	// 3. Hosted Checkout URL allowlist & canonical catalog smoke checks
	const std::string_view gold_asset = "XAUT";
	if (!paymos::IsValidCheckoutUrl("https://checkout.paymos.io/invoice/inv_smoke_1") ||
	    !paymos::IsValidCheckoutUrl("https://pay.paymos.io/i/inv_smoke_1") ||
	    paymos::IsStablecoin(gold_asset) || !paymos::IsGoldBackedAsset(gold_asset) ||
	    paymos::IsWithdrawalNetwork("NEAR") || !paymos::IsDepositNetwork("NEAR")) {
		std::cerr << "Catalog or checkout URL check failed\n";
		return 1;
	}

	// 4. Secret redaction smoke check
	const std::string scrubbed = paymos::RedactSecrets("failed with sk_test_smoke_secret_99");
	if (scrubbed != "failed with [REDACTED]") {
		std::cerr << "Redaction failed: " << scrubbed << "\n";
		return 1;
	}

	std::cout << "paymos_webhook bcr_smoke PASSED\n";
	return 0;
}
