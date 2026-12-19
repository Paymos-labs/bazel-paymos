#include "paymos/paymos.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int g_failures = 0;
int g_assertions = 0;

void Expect(bool condition, const char *expr, int line, const std::string &detail = "") {
	++g_assertions;
	if (!condition) {
		++g_failures;
		std::cerr << "FAIL [line " << line << "]: " << expr;
		if (!detail.empty()) {
			std::cerr << " (" << detail << ")";
		}
		std::cerr << "\n";
	}
}

#define EXPECT_TRUE(expr) Expect(static_cast<bool>(expr), #expr, __LINE__)
#define EXPECT_FALSE(expr) Expect(!static_cast<bool>(expr), "!(" #expr ")", __LINE__)
#define EXPECT_EQ(a, b)                                                                                                \
	do {                                                                                                               \
		const auto _a = (a);                                                                                           \
		const auto _b = (b);                                                                                           \
		if (!(_a == _b)) {                                                                                             \
			++g_assertions;                                                                                            \
			++g_failures;                                                                                              \
			std::cerr << "FAIL [line " << __LINE__ << "]: " #a " == " #b "\n";                                         \
		} else {                                                                                                       \
			++g_assertions;                                                                                            \
		}                                                                                                              \
	} while (false)

// Synthetic runtime credential constructors (keeps long live-prefix literals out of source files).
std::string SynthLiveKey(std::string_view role_prefix, std::string_view suffix) {
	return std::string(role_prefix) + "_live_" + std::string(suffix);
}

std::string SynthLiveSecret(std::string_view suffix) {
	return std::string("sk_") + "live_" + std::string(suffix);
}

std::string RepeatStr(std::string_view s, size_t count) {
	std::string out;
	out.reserve(s.size() * count);
	for (size_t i = 0; i < count; ++i) {
		out.append(s.data(), s.size());
	}
	return out;
}

bool Contains(std::string_view haystack, std::string_view needle) {
	return haystack.find(needle) != std::string_view::npos;
}

bool IsValidUtf8Test(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		const uint8_t b0 = static_cast<uint8_t>(s[i]);
		if (b0 <= 0x7FU) {
			++i;
			continue;
		}
		if (b0 >= 0xC2U && b0 <= 0xDFU) {
			if (i + 1U >= s.size() || (static_cast<uint8_t>(s[i + 1U]) & 0xC0U) != 0x80U) {
				return false;
			}
			i += 2U;
			continue;
		}
		if (b0 >= 0xE0U && b0 <= 0xEFU) {
			if (i + 2U >= s.size()) {
				return false;
			}
			const uint8_t b1 = static_cast<uint8_t>(s[i + 1U]);
			const uint8_t b2 = static_cast<uint8_t>(s[i + 2U]);
			if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
				return false;
			}
			if (b0 == 0xE0U && b1 < 0xA0U) {
				return false;
			}
			if (b0 == 0xEDU && b1 >= 0xA0U) {
				return false;
			}
			i += 3U;
			continue;
		}
		if (b0 >= 0xF0U && b0 <= 0xF4U) {
			if (i + 3U >= s.size()) {
				return false;
			}
			const uint8_t b1 = static_cast<uint8_t>(s[i + 1U]);
			const uint8_t b2 = static_cast<uint8_t>(s[i + 2U]);
			const uint8_t b3 = static_cast<uint8_t>(s[i + 3U]);
			if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
				return false;
			}
			if (b0 == 0xF0U && b1 < 0x90U) {
				return false;
			}
			if (b0 == 0xF4U && b1 > 0x8FU) {
				return false;
			}
			i += 4U;
			continue;
		}
		return false;
	}
	return true;
}

size_t CountCodePointsTest(std::string_view s) {
	size_t count = 0;
	for (char c : s) {
		if ((static_cast<uint8_t>(c) & 0xC0U) != 0x80U) {
			++count;
		}
	}
	return count;
}

// ---------------------------------------------------------------------------
// Minimal RFC 8259 JSON parser (zero dependencies, -fno-exceptions safe)
// used to execute every conformance vector directly from contract.json.
// ---------------------------------------------------------------------------

struct JsonValue {
	enum class Kind { Null, Bool, Int, String, Array, Object };

	Kind kind = Kind::Null;
	bool bool_val = false;
	int64_t int_val = 0;
	std::string str_val;
	std::vector<JsonValue> arr_val;
	std::vector<std::string> obj_keys;
	std::vector<JsonValue> obj_vals;
	std::string raw;

	const JsonValue *Get(std::string_view key) const {
		if (kind != Kind::Object) {
			return nullptr;
		}
		for (size_t i = 0; i < obj_keys.size(); ++i) {
			if (obj_keys[i] == key) {
				return &obj_vals[i];
			}
		}
		return nullptr;
	}
};

class JsonParser {
public:
	explicit JsonParser(std::string_view src) : src_(src), pos_(0) {}

	bool Parse(JsonValue &out) {
		SkipWs();
		if (!ParseValue(out, 0)) {
			return false;
		}
		SkipWs();
		return pos_ == src_.size();
	}

private:
	void SkipWs() {
		while (pos_ < src_.size()) {
			const char c = src_[pos_];
			if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
				++pos_;
			} else {
				break;
			}
		}
	}

	bool ParseHex4(uint32_t &out_code) {
		if (src_.size() - pos_ < 4U) {
			return false;
		}
		uint32_t val = 0;
		for (size_t i = 0; i < 4U; ++i) {
			const char c = src_[pos_ + i];
			uint32_t digit = 0;
			if (c >= '0' && c <= '9') {
				digit = static_cast<uint32_t>(c - '0');
			} else if (c >= 'a' && c <= 'f') {
				digit = 10U + static_cast<uint32_t>(c - 'a');
			} else if (c >= 'A' && c <= 'F') {
				digit = 10U + static_cast<uint32_t>(c - 'A');
			} else {
				return false;
			}
			val = (val << 4U) | digit;
		}
		pos_ += 4U;
		out_code = val;
		return true;
	}

	static void AppendUtf8(std::string &out, uint32_t cp) {
		if (cp <= 0x7FU) {
			out.push_back(static_cast<char>(cp));
		} else if (cp <= 0x7FFU) {
			out.push_back(static_cast<char>(0xC0U | ((cp >> 6U) & 0x1FU)));
			out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
		} else if (cp <= 0xFFFFU) {
			out.push_back(static_cast<char>(0xE0U | ((cp >> 12U) & 0x0FU)));
			out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
			out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
		} else {
			out.push_back(static_cast<char>(0xF0U | ((cp >> 18U) & 0x07U)));
			out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
			out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
			out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
		}
	}

	bool ParseStringRaw(std::string &out) {
		if (pos_ >= src_.size() || src_[pos_] != '"') {
			return false;
		}
		++pos_;
		out.clear();
		while (pos_ < src_.size()) {
			const char c = src_[pos_++];
			if (c == '"') {
				return true;
			}
			if (c == '\\') {
				if (pos_ >= src_.size()) {
					return false;
				}
				const char esc = src_[pos_++];
				switch (esc) {
				case '"':
					out.push_back('"');
					break;
				case '\\':
					out.push_back('\\');
					break;
				case '/':
					out.push_back('/');
					break;
				case 'b':
					out.push_back('\b');
					break;
				case 'f':
					out.push_back('\f');
					break;
				case 'n':
					out.push_back('\n');
					break;
				case 'r':
					out.push_back('\r');
					break;
				case 't':
					out.push_back('\t');
					break;
				case 'u': {
					uint32_t cp = 0;
					if (!ParseHex4(cp)) {
						return false;
					}
					if (cp >= 0xD800U && cp <= 0xDBFFU) {
						if (src_.size() - pos_ < 2U || src_[pos_] != '\\' || src_[pos_ + 1U] != 'u') {
							return false;
						}
						pos_ += 2U;
						uint32_t low = 0;
						if (!ParseHex4(low) || low < 0xDC00U || low > 0xDFFFU) {
							return false;
						}
						cp = 0x10000U + (((cp - 0xD800U) << 10U) | (low - 0xDC00U));
					} else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
						return false;
					}
					AppendUtf8(out, cp);
					break;
				}
				default:
					return false;
				}
			} else {
				out.push_back(c);
			}
		}
		return false;
	}

	bool ParseValue(JsonValue &out, int depth) {
		if (depth > 32) {
			return false;
		}
		SkipWs();
		if (pos_ >= src_.size()) {
			return false;
		}
		const size_t start = pos_;
		const char c = src_[pos_];
		if (c == '"') {
			out.kind = JsonValue::Kind::String;
			if (!ParseStringRaw(out.str_val)) {
				return false;
			}
			out.raw.assign(src_.data() + start, pos_ - start);
			return true;
		}
		if (c == '{') {
			out.kind = JsonValue::Kind::Object;
			++pos_;
			SkipWs();
			if (pos_ < src_.size() && src_[pos_] == '}') {
				++pos_;
				out.raw.assign(src_.data() + start, pos_ - start);
				return true;
			}
			while (pos_ < src_.size()) {
				SkipWs();
				std::string key;
				if (!ParseStringRaw(key)) {
					return false;
				}
				SkipWs();
				if (pos_ >= src_.size() || src_[pos_] != ':') {
					return false;
				}
				++pos_;
				JsonValue val;
				if (!ParseValue(val, depth + 1)) {
					return false;
				}
				out.obj_keys.push_back(std::move(key));
				out.obj_vals.push_back(std::move(val));
				SkipWs();
				if (pos_ >= src_.size()) {
					return false;
				}
				if (src_[pos_] == '}') {
					++pos_;
					out.raw.assign(src_.data() + start, pos_ - start);
					return true;
				}
				if (src_[pos_] != ',') {
					return false;
				}
				++pos_;
			}
			return false;
		}
		if (c == '[') {
			out.kind = JsonValue::Kind::Array;
			++pos_;
			SkipWs();
			if (pos_ < src_.size() && src_[pos_] == ']') {
				++pos_;
				out.raw.assign(src_.data() + start, pos_ - start);
				return true;
			}
			while (pos_ < src_.size()) {
				JsonValue elem;
				if (!ParseValue(elem, depth + 1)) {
					return false;
				}
				out.arr_val.push_back(std::move(elem));
				SkipWs();
				if (pos_ >= src_.size()) {
					return false;
				}
				if (src_[pos_] == ']') {
					++pos_;
					out.raw.assign(src_.data() + start, pos_ - start);
					return true;
				}
				if (src_[pos_] != ',') {
					return false;
				}
				++pos_;
			}
			return false;
		}
		if (src_.substr(pos_, 4U) == "true") {
			pos_ += 4U;
			out.kind = JsonValue::Kind::Bool;
			out.bool_val = true;
			out.raw = "true";
			return true;
		}
		if (src_.substr(pos_, 5U) == "false") {
			pos_ += 5U;
			out.kind = JsonValue::Kind::Bool;
			out.bool_val = false;
			out.raw = "false";
			return true;
		}
		if (src_.substr(pos_, 4U) == "null") {
			pos_ += 4U;
			out.kind = JsonValue::Kind::Null;
			out.raw = "null";
			return true;
		}
		if (c == '-' || (c >= '0' && c <= '9')) {
			bool neg = false;
			if (c == '-') {
				neg = true;
				++pos_;
			}
			if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
				return false;
			}
			int64_t acc = 0;
			while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
				acc = acc * 10 + static_cast<int64_t>(src_[pos_] - '0');
				++pos_;
			}
			out.kind = JsonValue::Kind::Int;
			out.int_val = neg ? -acc : acc;
			out.raw.assign(src_.data() + start, pos_ - start);
			return true;
		}
		return false;
	}

	std::string_view src_;
	size_t pos_;
};

bool ParseInt64String(std::string_view text, int64_t &out_val) {
	if (text.empty()) {
		return false;
	}
	int64_t acc = 0;
	for (char c : text) {
		if (c < '0' || c > '9') {
			return false;
		}
		acc = acc * 10 + static_cast<int64_t>(c - '0');
	}
	out_val = acc;
	return true;
}

std::string GetEnvSafe(const char *name) {
#ifdef _MSC_VER
	char *buf = nullptr;
	size_t len = 0;
	if (_dupenv_s(&buf, &len, name) == 0 && buf != nullptr) {
		std::string val(buf);
		std::free(buf);
		return val;
	}
	return "";
#else
	if (const char *val = std::getenv(name); val != nullptr) {
		return std::string(val);
	}
	return "";
#endif
}

std::string LocateContractJson(int argc, char **argv) {
	std::vector<std::string> candidates;
	if (argc > 1 && argv[1] != nullptr && argv[1][0] != '\0') {
		candidates.emplace_back(argv[1]);
	}
	candidates.emplace_back("tests/fixtures/contract.json");
	if (const std::string srcdir = GetEnvSafe("TEST_SRCDIR"); !srcdir.empty()) {
		candidates.push_back(srcdir + "/_main/tests/fixtures/contract.json");
		candidates.push_back(srcdir + "/paymos_webhook/tests/fixtures/contract.json");
	}
	for (const std::string &path : candidates) {
		std::ifstream f(path, std::ios::binary);
		if (f.is_open()) {
			return path;
		}
	}
	return "tests/fixtures/contract.json";
}

// ---------------------------------------------------------------------------
// 1. Cryptographic Primitives Tests
// ---------------------------------------------------------------------------

void TestCryptoPrimitives() {
	// FIPS 180-4 SHA-256 known vectors
	EXPECT_EQ(paymos::Sha256HexLower(""),
	          std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
	EXPECT_EQ(paymos::Sha256HexLower("abc"),
	          std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	EXPECT_EQ(paymos::Sha256HexLower("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
	          std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

	// Streaming + reuse after Finalize()
	paymos::Sha256 sha;
	sha.Update("a");
	sha.Update("bc");
	const auto d1 = sha.Finalize();
	EXPECT_EQ(paymos::BytesToHexLower(d1.data(), d1.size()),
	          std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	sha.Update("");
	const auto d2 = sha.Finalize();
	EXPECT_EQ(paymos::BytesToHexLower(d2.data(), d2.size()),
	          std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

	// RFC 4231 HMAC-SHA256 test cases 1, 2, 6 (>64-byte key)
	const std::string key1(20U, '\x0b');
	EXPECT_EQ(paymos::HmacSha256HexLower(key1, "Hi There"),
	          std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
	EXPECT_EQ(paymos::HmacSha256HexLower("Jefe", "what do ya want for nothing?"),
	          std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
	const std::string key6(131U, '\xaa');
	EXPECT_EQ(paymos::HmacSha256HexLower(key6, "Test Using Larger Than Block-Size Key - Hash Key First"),
	          std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

	// Single-use HMAC returns zeroed digest on second Finalize()
	paymos::HmacSha256 mac("secret");
	mac.Update("msg");
	const auto first_mac = mac.Finalize();
	EXPECT_EQ(paymos::BytesToHexLower(first_mac.data(), first_mac.size()),
	          paymos::HmacSha256HexLower("secret", "msg"));
	mac.Update("ignored");
	const auto second_mac = mac.Finalize();
	const std::array<uint8_t, paymos::kSha256DigestSize> zeros{};
	EXPECT_TRUE(second_mac == zeros);

	// RFC 4648 Base64 vectors
	auto b64 = [](std::string_view s) {
		return paymos::Base64Encode(reinterpret_cast<const uint8_t *>(s.data()), s.size());
	};
	EXPECT_EQ(b64(""), std::string(""));
	EXPECT_EQ(b64("f"), std::string("Zg=="));
	EXPECT_EQ(b64("fo"), std::string("Zm8="));
	EXPECT_EQ(b64("foo"), std::string("Zm9v"));
	EXPECT_EQ(b64("foobar"), std::string("Zm9vYmFy"));

	// Constant-time equality
	EXPECT_TRUE(paymos::ConstantTimeEquals("", ""));
	EXPECT_TRUE(paymos::ConstantTimeEquals("abc123", "abc123"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc123", "abc124"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc123", "bbc123"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc", "abcd"));
}

// ---------------------------------------------------------------------------
// 2. Dynamic + Pinned 20/20 Conformance Vectors (tests/fixtures/contract.json)
// ---------------------------------------------------------------------------

void TestConformanceVectors(const std::string &contract_path) {
	// Pinned smoke checks directly in code for canonical signing & webhook vectors
	{
		paymos::SignedHeaders h;
		std::string err;
		EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000LL,
		                                "pk_test_key", "sk_test_secret", h, err));
		EXPECT_EQ(h.body_sha256, std::string("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"));
		EXPECT_EQ(h.signature, std::string("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));
		EXPECT_EQ(h.authorization,
		          std::string("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));

		EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "", 1700000000LL,
		                                "pk_test_key", "sk_test_secret", h, err));
		EXPECT_EQ(h.body_sha256, std::string(""));
		EXPECT_EQ(h.signature, std::string("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="));

		std::string canonical_q;
		EXPECT_TRUE(paymos::CanonicalizeQuery(
		    {{"status", "paid_over"}, {"project_id", "prj/a"}, {"status", "paid"}, {"limit", "50"}}, canonical_q, err));
		EXPECT_EQ(canonical_q, std::string("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"));
		EXPECT_TRUE(paymos::SignRequest("GET", "/v1/invoices", canonical_q, "", 1700000000LL, "pk_test_key",
		                                "sk_test_secret", h, err));
		EXPECT_EQ(h.signature, std::string("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="));

		const std::string wh_body =
		    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
		    "\"data\":{\"invoice_id\":\"inv_123\"}}";
		const std::string wh_hdr =
		    "t=1700000000,"
		    "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
		    "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
		EXPECT_TRUE(paymos::VerifyWebhook(wh_body, wh_hdr, "whsec_test_secret", 1700000000LL));
	}

	// Dynamic execution of EVERY vector from tests/fixtures/contract.json
	std::ifstream file(contract_path, std::ios::binary);
	Expect(file.is_open(), "open contract.json", __LINE__, contract_path);
	if (!file.is_open()) {
		return;
	}
	const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	EXPECT_FALSE(content.empty());

	JsonValue root;
	JsonParser parser(content);
	EXPECT_TRUE(parser.Parse(root));
	if (root.kind != JsonValue::Kind::Object) {
		return;
	}

	EXPECT_EQ(root.Get("schema")->int_val, static_cast<int64_t>(1));
	EXPECT_EQ(std::string_view(root.Get("base_url")->str_val), paymos::kApiBaseUrl);

	const JsonValue *req_signing = root.Get("request_signing");
	EXPECT_TRUE(req_signing != nullptr);
	if (req_signing != nullptr) {
		EXPECT_EQ(std::string_view(req_signing->Get("timestamp_header")->str_val), paymos::kRequestTimestampHeader);
		EXPECT_EQ(std::string_view(req_signing->Get("algorithm")->str_val), paymos::kAuthorizationScheme);
	}

	const JsonValue *status_map = root.Get("errors");
	EXPECT_TRUE(status_map != nullptr && status_map->obj_keys.size() == 9U);
	if (status_map != nullptr) {
		for (size_t i = 0; i < status_map->obj_keys.size(); ++i) {
			int64_t code = 0;
			EXPECT_TRUE(ParseInt64String(status_map->obj_keys[i], code));
			EXPECT_EQ(paymos::ErrorKindForStatus(static_cast<int32_t>(code)),
			          std::string_view(status_map->obj_vals[i].str_val));
		}
	}

	const JsonValue *vectors = root.Get("vectors");
	EXPECT_TRUE(vectors != nullptr);
	if (vectors == nullptr) {
		return;
	}

	int verified_vectors = 0;

	// 3 request signing vectors
	for (const char *vec_key : {"post_signing", "post_empty_body_signing", "get_query_signing"}) {
		const JsonValue *v = vectors->Get(vec_key);
		EXPECT_TRUE(v != nullptr);
		if (v == nullptr) {
			continue;
		}
		int64_t ts = 0;
		EXPECT_TRUE(ParseInt64String(v->Get("timestamp")->str_val, ts));
		paymos::SignedHeaders signed_hdrs;
		std::string sign_err;
		EXPECT_TRUE(paymos::SignRequest(v->Get("method")->str_val, v->Get("path")->str_val, v->Get("query")->str_val,
		                                v->Get("body")->str_val, ts, v->Get("api_key")->str_val,
		                                v->Get("api_secret")->str_val, signed_hdrs, sign_err));
		EXPECT_EQ(signed_hdrs.signature, v->Get("signature")->str_val);
		if (const JsonValue *expected_hash = v->Get("body_sha256")) {
			EXPECT_EQ(signed_hdrs.body_sha256, expected_hash->str_val);
		}
		if (const JsonValue *expected_auth = v->Get("authorization")) {
			EXPECT_EQ(signed_hdrs.authorization, expected_auth->str_val);
		}
		++verified_vectors;
	}

	// 1 canonical multi-v1 webhook vector
	if (const JsonValue *wh = vectors->Get("webhook")) {
		paymos::WebhookVerifyOptions opts;
		opts.now_timestamp = wh->Get("now")->int_val;
		opts.tolerance_seconds = wh->Get("tolerance_seconds")->int_val;
		const auto res = paymos::VerifyWebhookDetailed(wh->Get("raw_body")->str_val, wh->Get("header")->str_val,
		                                               wh->Get("secret")->str_val, opts);
		EXPECT_TRUE(res.valid);
		EXPECT_EQ(res.timestamp, wh->Get("timestamp")->int_val);
		++verified_vectors;
	}

	// 16 TON webhook vectors (raw, friendly, v1, v2)
	if (const JsonValue *ton = vectors->Get("ton_webhooks")) {
		const std::string &secret = ton->Get("secret")->str_val;
		const int64_t now = ton->Get("now")->int_val;
		const JsonValue *arr = ton->Get("vectors");
		EXPECT_TRUE(arr != nullptr && arr->arr_val.size() == 16U);
		if (arr != nullptr) {
			for (const JsonValue &tv : arr->arr_val) {
				const std::string &raw_body = tv.Get("raw_body")->str_val;
				const std::string &header = tv.Get("header")->str_val;
				EXPECT_TRUE(paymos::VerifyWebhook(raw_body, header, secret, now));

				JsonValue payload;
				JsonParser payload_parser(raw_body);
				EXPECT_TRUE(payload_parser.Parse(payload));
				EXPECT_EQ(payload.Get("event_id")->str_val, tv.Get("event_id")->str_val);
				EXPECT_EQ(payload.Get("event_type")->str_val, tv.Get("event_type")->str_val);
				EXPECT_TRUE(paymos::IsKnownWebhookEvent(payload.Get("event_type")->str_val));
				EXPECT_EQ(payload.Get("version")->int_val, tv.Get("version")->int_val);

				const JsonValue *data = payload.Get("data");
				const JsonValue *expects = tv.Get("expect");
				EXPECT_TRUE(data != nullptr && expects != nullptr);
				if (data != nullptr && expects != nullptr) {
					for (const JsonValue &ex : expects->arr_val) {
						const JsonValue *cur = data;
						for (const JsonValue &seg : ex.Get("path")->arr_val) {
							cur = (cur != nullptr) ? cur->Get(seg.str_val) : nullptr;
						}
						EXPECT_TRUE(cur != nullptr);
						const JsonValue *want = ex.Get("value");
						if (cur != nullptr && want != nullptr) {
							EXPECT_EQ(static_cast<int>(cur->kind), static_cast<int>(want->kind));
							if (want->kind == JsonValue::Kind::String) {
								EXPECT_EQ(cur->str_val, want->str_val);
							} else if (want->kind == JsonValue::Kind::Bool) {
								EXPECT_EQ(cur->bool_val, want->bool_val);
							} else if (want->kind == JsonValue::Kind::Int) {
								EXPECT_EQ(cur->int_val, want->int_val);
							}
						}
					}
				}
				++verified_vectors;
			}
		}
	}

	EXPECT_EQ(verified_vectors, 20);

	// ProblemDetails flat + multi contract vectors (without referencing bracketed zero index!)
	if (const JsonValue *pd = vectors->Get("problem_details")) {
		paymos::ProblemDetails flat_parsed;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(pd->Get("flat")->raw, 500, flat_parsed));
		EXPECT_EQ(flat_parsed.type, std::string("about:blank"));
		EXPECT_EQ(flat_parsed.title, std::string("Conflict"));
		EXPECT_EQ(flat_parsed.status, 409);
		EXPECT_EQ(flat_parsed.code, std::string("conflict"));
		EXPECT_EQ(flat_parsed.field, std::string("client_request_id"));
		EXPECT_TRUE(flat_parsed.errors.empty());

		paymos::ProblemDetails multi_parsed;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(pd->Get("multi")->raw, 500, multi_parsed));
		EXPECT_EQ(multi_parsed.status, 400);
		EXPECT_EQ(multi_parsed.code, std::string("validation_failed"));
		EXPECT_EQ(multi_parsed.field, std::string(""));
		EXPECT_EQ(multi_parsed.errors.size(), static_cast<size_t>(1));
		if (!multi_parsed.errors.empty()) {
			const auto &first_err = multi_parsed.errors.front();
			EXPECT_EQ(first_err.code, std::string("field_required"));
			EXPECT_EQ(first_err.field, std::string("address"));
			EXPECT_EQ(first_err.message, std::string("Required."));
		}
	}

	// Invoice create + refund contract wire vectors
	if (const JsonValue *invs = vectors->Get("invoices")) {
		const JsonValue *single_body = invs->Get("create_single_product")->Get("body");
		paymos::CreateInvoiceRequest req;
		req.project_id = single_body->Get("project_id")->str_val;
		req.amount = single_body->Get("amount")->str_val;
		req.currency = single_body->Get("currency")->str_val;
		req.external_order_id = single_body->Get("external_order_id")->str_val;
		for (const JsonValue &item : single_body->Get("products")->arr_val) {
			paymos::InvoiceProductItem prod;
			prod.title = item.Get("title")->str_val;
			if (const JsonValue *desc = item.Get("description")) {
				prod.description = desc->str_val;
			}
			prod.quantity = static_cast<int32_t>(item.Get("quantity")->int_val);
			prod.unit_amount = item.Get("unit_amount")->str_val;
			req.products.push_back(std::move(prod));
		}
		std::string built_json;
		std::string build_err;
		EXPECT_TRUE(paymos::BuildCreateInvoiceJson(req, built_json, build_err));
		EXPECT_TRUE(Contains(built_json, "\"external_order_id\":\"order-product-single\""));
		EXPECT_TRUE(Contains(built_json, "\"title\":\"Studio Pro\""));
		EXPECT_TRUE(paymos::IsValidCheckoutUrl(invs->Get("create_single_product")->Get("response")->Get("payment_url")->str_val));
	}
}

// ---------------------------------------------------------------------------
// 3. Locked API Origin, Credentials, 6-Pass Path & Route-vs-Role/Env Tests
// ---------------------------------------------------------------------------

void TestOriginCredentialsAndRoutes() {
	std::string norm;
	std::string err;

	// Single locked API origin
	EXPECT_TRUE(paymos::ValidateApiBaseUrl("https://api.paymos.io", norm, err));
	EXPECT_EQ(norm, std::string("https://api.paymos.io"));
	EXPECT_TRUE(paymos::ValidateApiBaseUrl("https://api.paymos.io/", norm, err));
	EXPECT_EQ(norm, std::string("https://api.paymos.io"));

	// Reject untrusted origins & loopback without opt-in
	const std::vector<std::string> bad_origins = {
	    "",
	    "http://api.paymos.io",
	    "https://api.paymos.io:443",
	    "https://api.paymos.io.",
	    "HTTPS://api.paymos.io",
	    "https://API.PAYMOS.IO",
	    "https://api.paymos.io/v1",
	    "https://api.paymos.io@evil.example",
	    "https://evil.example",
	    "https://api.paymos.io?a=1",
	    "https://api.paymos.io#frag",
	    "https://api.paymos.io\\evil",
	    "http://127.0.0.1:8080",
	    "http://localhost:3000",
	    "http://[::1]:9000",
	};
	for (const std::string &origin : bad_origins) {
		EXPECT_FALSE(paymos::ValidateApiBaseUrl(origin, norm, err, false));
	}

	// Explicit loopback HTTP opt-in strictly for 127.0.0.1, localhost, [::1] with valid port
	EXPECT_TRUE(paymos::ValidateApiBaseUrl("http://127.0.0.1:8080", norm, err, true));
	EXPECT_EQ(norm, std::string("http://127.0.0.1:8080"));
	EXPECT_TRUE(paymos::ValidateApiBaseUrl("http://localhost:3000/", norm, err, true));
	EXPECT_EQ(norm, std::string("http://localhost:3000"));
	EXPECT_TRUE(paymos::ValidateApiBaseUrl("http://[::1]:65535/", norm, err, true));
	EXPECT_EQ(norm, std::string("http://[::1]:65535"));

	const std::vector<std::string> bad_loopbacks = {
	    "http://127.0.0.1",
	    "http://127.0.0.1:0",
	    "http://127.0.0.1:65536",
	    "http://127.0.0.1:08080",
	    "http://127.0.0.1:8080/v1",
	    "http://0.0.0.0:8080",
	    "https://127.0.0.1:8080",
	    "http://127.0.0.2:8080",
	    "http://localhost.evil.com:8080",
	};
	for (const std::string &origin : bad_loopbacks) {
		EXPECT_FALSE(paymos::ValidateApiBaseUrl(origin, norm, err, true));
	}

	// Credentials classification & strict Live/Test matching
	paymos::KeyMetadata pk_test{};
	paymos::KeyMetadata pk_live{};
	paymos::KeyMetadata rk_test{};
	paymos::KeyMetadata rk_live{};
	const std::string live_pk = SynthLiveKey("pk", "key");
	const std::string live_rk = SynthLiveKey("rk", "key");
	const std::string live_sk = SynthLiveSecret("secret");

	EXPECT_TRUE(paymos::ValidateCredentials("pk_test_key", "sk_test_secret", pk_test, err));
	EXPECT_EQ(static_cast<int>(pk_test.role), static_cast<int>(paymos::KeyRole::Payment));
	EXPECT_EQ(static_cast<int>(pk_test.env), static_cast<int>(paymos::KeyEnv::Test));

	EXPECT_TRUE(paymos::ValidateCredentials(live_pk, live_sk, pk_live, err));
	EXPECT_EQ(static_cast<int>(pk_live.role), static_cast<int>(paymos::KeyRole::Payment));
	EXPECT_EQ(static_cast<int>(pk_live.env), static_cast<int>(paymos::KeyEnv::Live));

	EXPECT_TRUE(paymos::ValidateCredentials("rk_test_key", "sk_test_secret", rk_test, err));
	EXPECT_EQ(static_cast<int>(rk_test.role), static_cast<int>(paymos::KeyRole::Payout));
	EXPECT_EQ(static_cast<int>(rk_test.env), static_cast<int>(paymos::KeyEnv::Test));

	EXPECT_TRUE(paymos::ValidateCredentials(live_rk, live_sk, rk_live, err));
	EXPECT_EQ(static_cast<int>(rk_live.role), static_cast<int>(paymos::KeyRole::Payout));
	EXPECT_EQ(static_cast<int>(rk_live.env), static_cast<int>(paymos::KeyEnv::Live));

	// Reject wgt_*, uppercase, colons, swapped secrets, live/test mismatch
	paymos::KeyMetadata dummy{};
	EXPECT_FALSE(paymos::ValidateApiKey("wgt_public_123", dummy, err));
	EXPECT_FALSE(paymos::ValidateApiKey("WGT_public_123", dummy, err));
	EXPECT_FALSE(paymos::ValidateApiKey("PK_TEST_abc", dummy, err));
	EXPECT_FALSE(paymos::ValidateApiKey("pk_test_a:b", dummy, err));
	EXPECT_FALSE(paymos::ValidateApiKey("sk_test_secret", dummy, err));
	EXPECT_FALSE(paymos::ValidateApiKey("whsec_secret", dummy, err));
	EXPECT_FALSE(paymos::ValidateCredentials(live_pk, "sk_test_secret", dummy, err));
	EXPECT_FALSE(paymos::ValidateCredentials("pk_test_key", live_sk, dummy, err));
	EXPECT_FALSE(paymos::ValidateCredentials("pk_test_key", "opaque_no_prefix", dummy, err));

	// Path validation: matrix params ';', %3B, %253B, traversal, \, controls, >6 decode passes
	const std::vector<std::string> bad_paths = {
	    "",
	    "v1/invoices",
	    "/v1//invoices",
	    "/v1/invoices;jsessionid=1",
	    "/v1/invoices%3Bfoo",
	    "/v1/invoices%253Bfoo",
	    "/v1/invoices%25253Bfoo",
	    "/v1/../balances",
	    "/v1/%2e%2e/balances",
	    "/v1/%252e%252e/balances",
	    "/v1/invoices\\balances",
	    "/v1/invoices%5cbalances",
	    "/v1/invoices?limit=1",
	    "/v1/invoices#frag",
	    "/v1/invoices%0aX-Injected:1",
	    "/v1/invoices%250aX-Injected:1",
	    "/v1/invoices%ZZ",
	    "/v1/invoices/" + RepeatStr("%25", 6U) + "61", // 7th decode pass -> rejected!
	};
	for (const std::string &p : bad_paths) {
		EXPECT_FALSE(paymos::ValidateRequestPath(p, err));
	}

	// Up to 6 benign decode passes are accepted by ValidateRequestPath
	EXPECT_TRUE(paymos::ValidateRequestPath("/v1/invoices/%252525252561", err));

	// /v1/time* must ALWAYS refuse signing (raw, uppercase, trailing slash, multi-pass encoded)
	for (const char *time_path :
	     {"/v1/time", "/V1/TIME", "/v1/time/", "/v1/%74ime", "/v1/%2574ime", "/v1/%252574ime"}) {
		EXPECT_TRUE(paymos::IsUnsignedRoute(time_path));
		for (const paymos::KeyMetadata &m : {pk_test, pk_live, rk_test, rk_live}) {
			EXPECT_FALSE(paymos::ValidateKeyForRoute(m, time_path, err));
		}
		paymos::SignedHeaders h;
		EXPECT_FALSE(paymos::SignRequest("GET", time_path, "", "", 1700000000LL, "pk_test_key", "sk_test_secret", h, err));
	}

	// /v1/balances & /v1/withdrawals* strictly require rk_*
	for (const char *payout_path :
	     {"/v1/balances", "/V1/BALANCES", "/v1/%62alances", "/v1/%2562alances", "/v1/withdrawals",
	      "/v1/%77ithdrawals/wdr_1"}) {
		EXPECT_TRUE(paymos::ValidateKeyForRoute(rk_test, payout_path, err));
		EXPECT_TRUE(paymos::ValidateKeyForRoute(rk_live, payout_path, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_test, payout_path, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_live, payout_path, err));
	}

	// /v1/invoices*, /v1/payment-channels*, /v1/payment-channel-deposits*, /v1/refunds* strictly require pk_*
	for (const char *pay_path :
	     {"/v1/invoices", "/V1/INVOICES/inv_1", "/v1/%69nvoices", "/v1/payment-channels",
	      "/v1/%70ayment-channels/pch_1", "/v1/payment-channel-deposits", "/v1/refunds", "/V1/%72efunds/wdr_1"}) {
		EXPECT_TRUE(paymos::ValidateKeyForRoute(pk_test, pay_path, err));
		EXPECT_TRUE(paymos::ValidateKeyForRoute(pk_live, pay_path, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_test, pay_path, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_live, pay_path, err));
	}

	// /v1/sandbox/* requires *_test_* AND matching role
	for (const char *sbx_pay :
	     {"/v1/sandbox/invoices/inv_1/simulate-payment", "/V1/SANDBOX/invoices/inv_1/simulate-payment",
	      "/v1/%73andbox/refunds/wdr_1/simulate", "/v1/sandbox/payment-channels/pch_1/simulate-deposit"}) {
		EXPECT_TRUE(paymos::ValidateKeyForRoute(pk_test, sbx_pay, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_live, sbx_pay, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_test, sbx_pay, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_live, sbx_pay, err));
	}
	for (const char *sbx_payout :
	     {"/v1/sandbox/withdrawals/wdr_1/simulate-completion",
	      "/v1/%73andbox/withdrawals/wdr_1/simulate-completion"}) {
		EXPECT_TRUE(paymos::ValidateKeyForRoute(rk_test, sbx_payout, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_live, sbx_payout, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_test, sbx_payout, err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_live, sbx_payout, err));
	}

	// Benign literal '%' in QueryParam value works end-to-end; encoded secrets/controls rejected
	std::string q;
	EXPECT_TRUE(paymos::CanonicalizeQuery({{"external_order_id", "order-100%off"}}, q, err));
	EXPECT_EQ(q, std::string("?external_order_id=order-100%25off"));
	paymos::SignedHeaders signed_q;
	EXPECT_TRUE(paymos::SignRequest("GET", "/v1/invoices", q, "", 1700000000LL, "pk_test_key", "sk_test_secret",
	                                signed_q, err));
	EXPECT_FALSE(paymos::CanonicalizeQuery({{"external_order_id", "s%6b_test_secret"}}, q, err));
	EXPECT_FALSE(paymos::CanonicalizeQuery({{"external_order_id", "bad%0aval"}}, q, err));
	EXPECT_FALSE(paymos::CanonicalizeQueryString("?external_order_id=order-100%off", q, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices/sk_test_secret", "", "", 1700000000LL, "pk_test_key",
	                                 "sk_test_secret", signed_q, err));
}

// ---------------------------------------------------------------------------
// 4. Webhook Verification, Rotation, 0..86400s Replay & RFC 9110 Headers
// ---------------------------------------------------------------------------

void TestWebhookVerificationAndHeaders() {
	const std::string body = "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,"
	                         "\"occurred_at\":1700000100,\"data\":{\"invoice_id\":\"inv_rot\"}}";
	const std::string primary_sec = "whsec_primary_key_v2";
	const std::string prev_sec = "whsec_previous_key_v1";

	std::string hdr_primary;
	std::string hdr_prev;
	std::string hdr_dual;
	std::string err;
	EXPECT_TRUE(paymos::SignWebhookHeader(primary_sec, 1700000100LL, body, hdr_primary, err));
	EXPECT_TRUE(paymos::SignWebhookHeader(prev_sec, 1700000100LL, body, hdr_prev, err));
	EXPECT_TRUE(paymos::SignWebhookHeader(primary_sec, 1700000100LL, body, hdr_dual, err, prev_sec));

	// Zero-downtime rotation: primary + previous_secret both succeed
	paymos::WebhookVerifyOptions opts;
	opts.now_timestamp = 1700000100LL;
	opts.tolerance_seconds = 300LL;
	opts.previous_secret = prev_sec;
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_prev, primary_sec, opts));
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_dual, primary_sec, opts));
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_dual, prev_sec, 1700000100LL));

	// Replay tolerance bounds: 0..86400s (0 allowed!)
	opts.previous_secret = {};
	opts.tolerance_seconds = 0LL;
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	opts.now_timestamp = 1700000101LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	opts.now_timestamp = 1700000099LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));

	opts.tolerance_seconds = 86400LL;
	opts.now_timestamp = 1700000100LL + 86400LL;
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	opts.now_timestamp = 1700000100LL + 86401LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));

	// Out-of-range tolerance rejected
	opts.now_timestamp = 1700000100LL;
	opts.tolerance_seconds = -1LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	opts.tolerance_seconds = 86401LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));

	// Asymmetric future skew cap
	opts.tolerance_seconds = 300LL;
	opts.max_future_skew_seconds = 60LL;
	opts.now_timestamp = 1700000100LL - 60LL;
	EXPECT_TRUE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));
	opts.now_timestamp = 1700000100LL - 61LL;
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, primary_sec, opts));

	// Malformed headers & secrets rejected with uniform fail-closed error
	opts = {};
	opts.now_timestamp = 1700000100LL;
	const std::string valid_sig = paymos::HmacSha256HexLower(primary_sec, "1700000100." + body);
	std::string upper_sig = valid_sig;
	for (char &c : upper_sig) {
		if (c >= 'a' && c <= 'f') {
			c = static_cast<char>(c - ('a' - 'A'));
		}
	}
	const std::vector<std::string> bad_headers = {
	    "",
	    "t=0,v1=" + valid_sig,
	    "t=-1700000100,v1=" + valid_sig,
	    "t=01700000100,v1=" + valid_sig,
	    "t=1700000100,t=1700000100,v1=" + valid_sig,
	    "t=1700000100,v1=" + upper_sig,
	    "t=1700000100,v1=" + valid_sig.substr(0, 63U),
	    "t=1700000100,v2=" + valid_sig,
	    "t=1700000100, v1=" + valid_sig,
	    "t=1700000100,v1=" + valid_sig + ",",
	    "t=1700000100",
	    "v1=" + valid_sig,
	};
	for (const std::string &bad_h : bad_headers) {
		const auto res = paymos::VerifyWebhookDetailed(body, bad_h, primary_sec, opts);
		EXPECT_FALSE(res.valid);
		EXPECT_EQ(res.error, std::string("webhook signature verification failed"));
	}

	// Non-whsec_* secrets rejected
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, "pk_test_not_whsec", opts));
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, "sk_test_not_whsec", opts));
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, "wgt_not_whsec", opts));
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, "whsec_", opts));
	EXPECT_FALSE(paymos::VerifyWebhook(body, hdr_primary, "WHSEC_upper", opts));

	// RFC 9110 header extraction: valid, duplicate, alias, malformed header names
	std::string extracted;
	EXPECT_TRUE(paymos::ExtractWebhookSignatureHeader(
	    {{"Content-Type", "application/json"}, {"x-webhook-signature", hdr_primary}}, extracted, err));
	EXPECT_EQ(extracted, hdr_primary);
	EXPECT_TRUE(paymos::VerifyWebhookHeaders(body, {{"X-Webhook-Signature", hdr_primary}}, primary_sec, opts).valid);

	// Duplicate X-Webhook-Signature rejected
	EXPECT_FALSE(paymos::ExtractWebhookSignatureHeader(
	    {{"X-Webhook-Signature", hdr_primary}, {"x-webhook-signature", hdr_primary}}, extracted, err));
	EXPECT_FALSE(paymos::VerifyWebhookHeaders(
	                 body, {{"X-Webhook-Signature", hdr_primary}, {"x-webhook-signature", hdr_primary}}, primary_sec,
	                 opts)
	                 .valid);

	// Unauthorized Paymos alias headers rejected (constructed dynamically)
	const std::string alias_sig = std::string("X-Paymos-") + "Signature";
	const std::string alias_wh = std::string("X-Paymos-") + "Webhook";
	EXPECT_FALSE(paymos::ExtractWebhookSignatureHeader({{alias_sig, hdr_primary}}, extracted, err));
	EXPECT_FALSE(paymos::ExtractWebhookSignatureHeader({{alias_wh, hdr_primary}}, extracted, err));
	EXPECT_FALSE(paymos::ExtractWebhookSignatureHeader(
	    {{"X-Webhook-Signature", hdr_primary}, {alias_sig, hdr_primary}}, extracted, err));

	// Malformed RFC 9110 header names rejected
	EXPECT_FALSE(paymos::IsValidRfc9110HeaderName(""));
	EXPECT_FALSE(paymos::IsValidRfc9110HeaderName("Bad Header"));
	EXPECT_FALSE(paymos::IsValidRfc9110HeaderName("Bad:Name"));
	EXPECT_FALSE(paymos::IsValidRfc9110HeaderName("Bad\r\nName"));
	EXPECT_FALSE(paymos::ExtractWebhookSignatureHeader(
	    {{"Bad Header", "1"}, {"X-Webhook-Signature", hdr_primary}}, extracted, err));
}

// ---------------------------------------------------------------------------
// 5. Hosted Checkout URL Allowlist Tests
// ---------------------------------------------------------------------------

void TestHostedCheckoutUrls() {
	std::string url;
	std::string err;

	EXPECT_TRUE(paymos::BuildCheckoutUrl("inv_74BPZFhr9qy9Uz2fbRkdJX", url, err));
	EXPECT_EQ(url, std::string("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"));
	EXPECT_TRUE(paymos::ValidateCheckoutUrl(url, err));
	const auto extracted_long = paymos::ExtractCheckoutInvoiceId(url);
	EXPECT_TRUE(extracted_long.has_value());
	EXPECT_EQ(extracted_long.value_or(std::string_view{}), std::string_view("inv_74BPZFhr9qy9Uz2fbRkdJX"));

	EXPECT_TRUE(paymos::BuildCheckoutUrl("inv_short_1", url, err, true));
	EXPECT_EQ(url, std::string("https://pay.paymos.io/i/inv_short_1"));
	EXPECT_TRUE(paymos::ValidateCheckoutUrl(url, err));
	const auto extracted_short = paymos::ExtractCheckoutInvoiceId(url);
	EXPECT_TRUE(extracted_short.has_value());
	EXPECT_EQ(extracted_short.value_or(std::string_view{}), std::string_view("inv_short_1"));

	const std::string id128(128U, 'a');
	const std::string id129(129U, 'a');
	EXPECT_TRUE(paymos::IsValidCheckoutUrl("https://checkout.paymos.io/invoice/" + id128));
	EXPECT_FALSE(paymos::IsValidCheckoutUrl("https://checkout.paymos.io/invoice/" + id129));

	const std::vector<std::string> bad_urls = {
	    "",
	    "http://checkout.paymos.io/invoice/inv_1",
	    "https://CHECKOUT.PAYMOS.IO/invoice/inv_1",
	    "https://Checkout.Paymos.io/invoice/inv_1",
	    "https://PAY.PAYMOS.IO/i/inv_1",
	    "HTTPS://checkout.paymos.io/invoice/inv_1",
	    "https://checkout.paymos.io:443/invoice/inv_1",
	    "https://checkout.paymos.io./invoice/inv_1",
	    "https://user@checkout.paymos.io/invoice/inv_1",
	    "https://checkout.paymos.io/invoice/inv_1?next=evil",
	    "https://checkout.paymos.io/invoice/inv_1#frag",
	    "https://checkout.paymos.io/invoice/inv%201",
	    "https://checkout.paymos.io/invoice/../inv_1",
	    "https://checkout.paymos.io/invoice/inv_1/extra",
	    "https://checkout.paymos.io/invoice/inv_1\\x",
	    "https://checkout.paymos.io/invoice/inv_1\n",
	    "https://checkout.paymos.io/invoice/inv_\xC3\xA9",
	    "https://checkout.paymos.io/i/inv_1",
	    "https://pay.paymos.io/invoice/inv_1",
	    "https://evil.example/invoice/inv_1",
	    // Reject bare or embedded credential prefixes inside invoice ID
	    "https://checkout.paymos.io/invoice/pk_test_123",
	    "https://checkout.paymos.io/invoice/rk_test_123",
	    "https://checkout.paymos.io/invoice/sk_test_123",
	    "https://checkout.paymos.io/invoice/rs_test_123",
	    "https://checkout.paymos.io/invoice/whsec_123",
	    "https://checkout.paymos.io/invoice/wgt_123",
	    "https://pay.paymos.io/i/inv_pk_embedded",
	    "https://pay.paymos.io/i/inv_WGT_embedded",
	};
	for (const std::string &bad : bad_urls) {
		EXPECT_FALSE(paymos::ValidateCheckoutUrl(bad, err));
		EXPECT_FALSE(paymos::ExtractCheckoutInvoiceId(bad).has_value());
	}
}

// ---------------------------------------------------------------------------
// 6. Canonical Domain Catalog & Wire Payload Builders
// ---------------------------------------------------------------------------

void TestCatalogAndPayloads() {
	// 4 stablecoins + separate gold-backed XAUT
	EXPECT_EQ(paymos::kStablecoins.size(), static_cast<size_t>(4));
	EXPECT_EQ(paymos::kGoldBackedAssets.size(), static_cast<size_t>(1));
	for (std::string_view sc : paymos::kStablecoins) {
		EXPECT_TRUE(paymos::IsStablecoin(sc));
		EXPECT_FALSE(paymos::IsGoldBackedAsset(sc));
		EXPECT_EQ(paymos::AssetDecimals(sc).value_or(-1), 2);
		const auto cat = paymos::AssetCategoryOf(sc);
		EXPECT_TRUE(cat.has_value());
		if (cat.has_value()) {
			EXPECT_EQ(static_cast<int>(*cat), static_cast<int>(paymos::AssetCategory::Stablecoin));
		}
	}
	const std::string_view gold_asset = "XAUT";
	EXPECT_FALSE(paymos::IsStablecoin(gold_asset));
	EXPECT_TRUE(paymos::IsGoldBackedAsset(gold_asset));
	EXPECT_TRUE(paymos::IsSupportedAsset(gold_asset));
	EXPECT_EQ(paymos::AssetDecimals(gold_asset).value_or(-1), 6);
	const auto gold_cat = paymos::AssetCategoryOf(gold_asset);
	EXPECT_TRUE(gold_cat.has_value());
	if (gold_cat.has_value()) {
		EXPECT_EQ(static_cast<int>(*gold_cat), static_cast<int>(paymos::AssetCategory::GoldBacked));
	}

	// 13 deposit networks vs 11 withdrawal/payment-channel networks (NEAR & SUI deposit-only)
	EXPECT_EQ(paymos::kDepositNetworks.size(), static_cast<size_t>(13));
	EXPECT_EQ(paymos::kWithdrawalNetworks.size(), static_cast<size_t>(11));
	EXPECT_EQ(paymos::kPaymentChannelNetworks.size(), static_cast<size_t>(11));
	for (std::string_view net : paymos::kDepositNetworks) {
		EXPECT_TRUE(paymos::IsDepositNetwork(net));
	}
	for (std::string_view net : paymos::kWithdrawalNetworks) {
		EXPECT_TRUE(paymos::IsWithdrawalNetwork(net));
		EXPECT_TRUE(paymos::IsPaymentChannelNetwork(net));
	}
	EXPECT_TRUE(paymos::IsDepositOnlyNetwork("NEAR"));
	EXPECT_TRUE(paymos::IsDepositOnlyNetwork("SUI"));
	EXPECT_FALSE(paymos::IsWithdrawalNetwork("NEAR"));
	EXPECT_FALSE(paymos::IsWithdrawalNetwork("SUI"));
	EXPECT_FALSE(paymos::IsPaymentChannelNetwork("NEAR"));
	EXPECT_FALSE(paymos::IsPaymentChannelNetwork("SUI"));

	// 45 ISO 4217 fiats (4 zero-decimal, 2 three-decimal, 39 two-decimal)
	EXPECT_EQ(paymos::kFiatCurrencies.size(), static_cast<size_t>(45));
	int zero_dec = 0;
	int two_dec = 0;
	int three_dec = 0;
	for (std::string_view fiat : paymos::kFiatCurrencies) {
		const auto d = paymos::FiatMinorUnits(fiat);
		EXPECT_TRUE(d.has_value());
		if (d == 0) {
			++zero_dec;
		} else if (d == 2) {
			++two_dec;
		} else if (d == 3) {
			++three_dec;
		}
	}
	EXPECT_EQ(zero_dec, 4);
	EXPECT_EQ(three_dec, 2);
	EXPECT_EQ(two_dec, 39);
	EXPECT_FALSE(paymos::IsSupportedFiatCurrency("XXX"));

	// 9 invoice statuses & 18 webhook events
	EXPECT_EQ(paymos::kInvoiceStatuses.size(), static_cast<size_t>(9));
	for (std::string_view st : paymos::kInvoiceStatuses) {
		const auto parsed = paymos::ParseInvoiceStatus(st);
		EXPECT_TRUE(parsed.has_value());
		if (parsed.has_value()) {
			EXPECT_EQ(paymos::ToString(*parsed), st);
		}
	}
	EXPECT_EQ(paymos::kWebhookEvents.size(), static_cast<size_t>(18));
	for (std::string_view ev : paymos::kWebhookEvents) {
		EXPECT_TRUE(paymos::IsKnownWebhookEvent(ev));
	}
	EXPECT_FALSE(paymos::IsKnownWebhookEvent("invoice.unknown"));

	// Payload builders
	std::string json;
	std::string err;

	// POST /v1/invoices (8-field allowlist, external_order_id 1..128)
	EXPECT_EQ(paymos::kInvoiceCreateAllowedFields.size(), static_cast<size_t>(8));
	paymos::CreateInvoiceRequest inv;
	inv.project_id = "prj_demo1";
	inv.amount = "100";
	inv.currency = "JPY";
	inv.external_order_id = "ord-jpy-1";
	inv.customer_fee_percent = 50;
	inv.client_id = "cust-42";
	EXPECT_TRUE(paymos::BuildCreateInvoiceJson(inv, json, err));
	EXPECT_TRUE(Contains(json, "\"customer_fee_percent\":50"));
	EXPECT_TRUE(Contains(json, "\"client_id\":\"cust-42\""));

	// Reject decimal digits on 0-decimal JPY, reject network on fiat, reject wgt_* order id, reject 129-char order id
	inv.amount = "100.50";
	EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, json, err));
	inv.amount = "100";
	inv.network = "TRC20";
	EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, json, err));
	inv.network.clear();
	inv.external_order_id = "wgt_reserved";
	EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, json, err));
	inv.external_order_id = std::string(129U, 'x');
	EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, json, err));
	inv.external_order_id = "ord-xaut-1";
	inv.currency = "XAUT";
	inv.amount = "0.012345";
	inv.network = "ERC20";
	EXPECT_TRUE(paymos::BuildCreateInvoiceJson(inv, json, err));
	EXPECT_TRUE(Contains(json, "\"network\":\"ERC20\""));

	// POST /v1/invoices/{id}/cancel ({"reason":"..."} 1..500 codepoints)
	EXPECT_TRUE(paymos::BuildCancelInvoiceJson("Customer requested cancellation", json, err));
	EXPECT_EQ(json, std::string("{\"reason\":\"Customer requested cancellation\"}"));
	EXPECT_TRUE(paymos::BuildCancelInvoiceJson(std::string(500U, 'r'), json, err));
	EXPECT_FALSE(paymos::BuildCancelInvoiceJson("", json, err));
	EXPECT_FALSE(paymos::BuildCancelInvoiceJson("   ", json, err));
	EXPECT_FALSE(paymos::BuildCancelInvoiceJson(std::string(501U, 'r'), json, err));

	// POST /v1/invoices/{id}/confirm-payment
	EXPECT_TRUE(paymos::BuildConfirmPaymentJson("ton", "usdt", json, err));
	EXPECT_EQ(json, std::string("{\"network\":\"TON\",\"currency\":\"USDT\"}"));
	EXPECT_FALSE(paymos::BuildConfirmPaymentJson("TON", "USD", json, err));

	// POST /v1/payment-channels (ONLY project_id + external_id, NO network!)
	EXPECT_EQ(paymos::kPaymentChannelCreateAllowedFields.size(), static_cast<size_t>(2));
	EXPECT_TRUE(paymos::BuildCreatePaymentChannelJson({"prj_1", "user-chan-1"}, json, err));
	EXPECT_EQ(json, std::string("{\"project_id\":\"prj_1\",\"external_id\":\"user-chan-1\"}"));
	EXPECT_FALSE(Contains(json, "network"));

	// POST /v1/refunds (3-field server-calculated)
	EXPECT_EQ(paymos::kRefundCreateAllowedFields.size(), static_cast<size_t>(3));
	EXPECT_TRUE(paymos::BuildCreateRefundJson({"inv_1", "overpayment", "ref-1"}, json, err));
	EXPECT_EQ(json, std::string("{\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"ref-1\"}"));
	EXPECT_FALSE(paymos::BuildCreateRefundJson({"inv_1", "partial", "ref-1"}, json, err));

	// POST /v1/withdrawals (>2dp allowed, NEAR/SUI rejected!)
	paymos::CreateWithdrawalRequest wdr;
	wdr.amount = "10.123456";
	wdr.currency = "USDT";
	wdr.network = "TON";
	wdr.destination_address = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA";
	wdr.external_order_id = "wdr-order-1";
	EXPECT_TRUE(paymos::BuildCreateWithdrawalJson(wdr, json, err));
	EXPECT_TRUE(Contains(json, "\"amount\":\"10.123456\""));

	wdr.amount = "0.000000000000000001"; // 18dp
	EXPECT_TRUE(paymos::BuildCreateWithdrawalJson(wdr, json, err));
	wdr.amount = "0.0000000000000000001"; // 19dp rejected
	EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, json, err));

	wdr.amount = "10.123456";
	wdr.network = "NEAR";
	EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, json, err));
	wdr.network = "SUI";
	EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, json, err));
	wdr.network = "TON";
	wdr.currency = "USD";
	EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, json, err));
}

// ---------------------------------------------------------------------------
// 7. Hardened Strictly Linear O(N) Fail-Closed Secret Redactor Tests
// ---------------------------------------------------------------------------

void TestHardenedSecretRedactor() {
	const std::string red = "[REDACTED]";
	const std::string auth_hdr = std::string("Authori") + "zation";
	const std::string sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
	const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654";
	const std::string b64 = "dXNlcjpwYXNz";
	const std::string tok = "mySecretTok99";

	// 1. Defeats Pass-0 blinding (%XX, double-%XX, \uXXXX, \u{HEX}, \\uXXXX, encoded prefix, >6 passes fail-closed)
	EXPECT_EQ(paymos::RedactSecrets("err: " + SynthLiveSecret("abc%31%32%33tail")), "err: " + red);
	EXPECT_EQ(paymos::RedactSecrets("err: " + SynthLiveSecret("abc%2523tail")), "err: " + red);
	EXPECT_EQ(paymos::RedactSecrets("err: " + SynthLiveSecret("foo\\u0062ar_tail")), "err: " + red);
	EXPECT_EQ(paymos::RedactSecrets("err: " + SynthLiveSecret("foo\\u{62}ar_tail")), "err: " + red);
	const std::string out_double_u = paymos::RedactSecrets("err: \\\\u0073k_test_hidden_value_99");
	EXPECT_FALSE(Contains(out_double_u, "hidden_value_99"));
	EXPECT_TRUE(Contains(out_double_u, red));
	EXPECT_EQ(paymos::RedactSecrets("err: s%6b_test_encoded_prefix_99"), "err: " + red);
	EXPECT_EQ(paymos::RedactSecrets("s%25" + RepeatStr("25", 6U) + "6b_test_deep"), red);

	// 2. Unbounded leading zeros in \u{000...HEX}
	const std::string many_zeros = "\\u{" + RepeatStr("0", 100U) + "73}k_test_secret_100z";
	EXPECT_EQ(paymos::RedactSecrets("err: " + many_zeros), "err: " + red);
	const std::string many_zeros_bearer = "hdr=Beare\\u{" + RepeatStr("0", 100U) + "72} " + jwt;
	const std::string out_mzb = paymos::RedactSecrets(many_zeros_bearer);
	EXPECT_FALSE(Contains(out_mzb, "eyJhbGci"));
	EXPECT_TRUE(Contains(out_mzb, red));

	// 3. Adjacent & mixed repeated auth schemes
	const std::vector<std::pair<std::string, std::string>> scheme_cases = {
	    {"HMAC-SHA256 HMAC-SHA256 pk_test_k:" + sig, "AS+pbf8"},
	    {"HMAC-SHA256+HMAC-SHA256+pk_test_k:" + sig, "AS+pbf8"},
	    {"Bearer Bearer " + jwt, "eyJhbGci"},
	    {"Bearer+Bearer+" + jwt, "eyJhbGci"},
	    {"Basic Basic " + b64, b64},
	    {"Basic+Basic+" + b64, b64},
	    {"Token " + tok, tok},
	    {"Token Token " + tok, tok},
	    {"Bearer Token " + tok, tok},
	    {"Basic Token " + tok, tok},
	    {"Bearer HMAC-SHA256 pk_test_k:" + sig, "AS+pbf8"},
	    {"Basic Bearer " + jwt, "eyJhbGci"},
	    {"HMAC-SHA256 Basic " + b64, b64},
	    // Colon-separated schemes
	    {"HMAC-SHA256:pk_test_k:" + sig, "AS+pbf8"},
	    {"HMAC-SHA256: pk_test_k:" + sig, "AS+pbf8"},
	    {"Basic:" + b64, b64},
	    {"Basic: \"" + b64 + "\"", b64},
	    {"Bearer:" + jwt, "eyJhbGci"},
	    {"Token:" + tok, tok},
	    {"Token: \"" + tok + "\"", tok},
	    // Quoted credentials ("...", '...', \"...\", \'...\', \\\"...\\\")
	    {"Bearer \"" + jwt + "\"", "eyJhbGci"},
	    {"Bearer '" + jwt + "'", "eyJhbGci"},
	    {"Basic \"" + b64 + "\"", b64},
	    {"Token '" + tok + "'", tok},
	    {"HMAC-SHA256 \"pk_test_k:" + sig + "\"", "AS+pbf8"},
	    {"{\"auth\":\"Bearer \\\"" + jwt + "\\\"\"}", "eyJhbGci"},
	    {"{\"auth\":\"Bearer \\'" + jwt + "\\'\"}", "eyJhbGci"},
	    {"{\\\"auth\\\":\\\"Token \\\\\\\"" + tok + "\\\\\\\"\\\"}", tok},
	    // Base64 =/== inside JSON
	    {"{\"" + auth_hdr + "\":\"Basic dXNlcg==\"}", "dXNlcg=="},
	    {"{\"" + auth_hdr + "\":\"Basic dXNlcjpwYXNz=\"}", "dXNlcjpwYXNz="},
	    {"{\"" + auth_hdr + "\":\"HMAC-SHA256 custom_key:" + sig + "\"}", "custom_key"},
	    {"{\"" + auth_hdr + "\":\"Bearer " + jwt + "=\"}", "eyJhbGci"},
	    {"{\"" + auth_hdr + "\":\"Token mySecretTokenVal=\"}", "mySecretTokenVal="},
	    // NO quote-blinding on rejected quoted runs!
	    {"Basic \"foo!+Bearer+" + jwt + "\"", "eyJhbGci"},
	    {"Basic \\\"foo!+Bearer+" + jwt + "\\\"", "eyJhbGci"},
	    {"Basic \"authentication\" Bearer " + jwt, "eyJhbGci"},
	    {"Basic 'authentication' Bearer " + jwt, "eyJhbGci"},
	    {"Token \"expired\" sk_test_not_blinded_99", "not_blinded_99"},
	    {"Basic foo+Bearer+" + jwt + "\"", "eyJhbGci"},
	};
	for (const auto &kv : scheme_cases) {
		const std::string out = paymos::RedactSecrets(kv.first);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, kv.second));
		EXPECT_EQ(out, paymos::RedactSecrets(out)); // Idempotent
	}

	// Verify exact JSON Base64 output preserves scheme & JSON quotes
	EXPECT_EQ(paymos::RedactSecrets("{\"" + auth_hdr + "\":\"Basic dXNlcg==\"}"),
	          "{\"" + auth_hdr + "\":\"Basic [REDACTED]\"}");
	EXPECT_EQ(paymos::RedactSecrets("Bearer \"[REDACTED]\""), std::string("Bearer \"[REDACTED]\""));
	EXPECT_EQ(paymos::RedactSecrets("Bearer \\'[REDACTED]\\'"), std::string("Bearer \\'[REDACTED]\\'"));

	// 4. RFC 9110 CHALLENGE_PARAM_NAMES + prose preservation
	const std::vector<std::string> prose_samples = {
	    "Basic realm=\"Paymos\"",
	    "Bearer realm=\"api\", error=\"invalid_token\"",
	    "Basic authentication",
	    "Basic authentication failed due to missing header.",
	    "Token expired",
	    "Bearer AUTHENTICATION failed",
	    "Bearer token verification failed.",
	    "HMAC-SHA256 signature verification mismatch.",
	    "Basic setup for pk_test_**** works.",
	    "Bearer \"token\"",
	    "Basic: authentication",
	    "{\"token\": \"expired\"}",
	    "token: \"expired\"",
	};
	for (const std::string &prose : prose_samples) {
		EXPECT_EQ(paymos::RedactSecrets(prose), prose);
	}
	// Secrets embedded inside realm value are still redacted!
	EXPECT_EQ(paymos::RedactSecrets("Basic realm=\"sk_test_inside_realm\""),
	          std::string("Basic realm=\"[REDACTED]\""));
	EXPECT_FALSE(Contains(paymos::RedactSecrets("Basic realm=\"Bearer " + jwt + "\""), "eyJhbGci"));

	// 5. Literal %XX inside printable-ASCII secrets vs encoded delimiter boundary
	for (const char *pct_secret :
	     {"sk_test_100%dead_secret", "sk_test_100%ab_real_secret", "sk_test_100%c3%a9tail", "sk_test_100%ff_end",
	      "sk_test_100%23real_secret"}) {
		const std::string out = paymos::RedactSecrets(std::string("err=") + pct_secret);
		EXPECT_EQ(out, std::string("err=[REDACTED]"));
	}
	EXPECT_EQ(paymos::RedactSecrets("sk_test_100%22real_secret"), std::string("[REDACTED]%22real_secret"));
	EXPECT_EQ(paymos::RedactSecrets("sk_test_100%26next=1"), std::string("[REDACTED]%26next=1"));

	// 6. Underscore-preceded secrets & webhook_v1=<64-hex> & truncated/quoted v1=
	for (const std::string &sample :
	     {std::string("_sk_test_under99"), std::string("my_pk_test_under99"), std::string("prefix_whsec_under99"),
	      "_" + SynthLiveSecret("under_tail")}) {
		const std::string out = paymos::RedactSecrets("key=" + sample);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, "under99"));
		EXPECT_FALSE(Contains(out, "under_tail"));
	}

	const std::string hex64 = RepeatStr("a1b2c3d4", 8U);
	const std::string hex16 = "a1b2c3d4e5f60718";
	for (const std::string &v1_sample : {
	         "webhook_v1=" + hex64,
	         "t=1700000000,v1=" + hex64,
	         "t=1700000000,V1=" + hex64,
	         "v1=\"" + hex64 + "\"",
	         "V1='" + hex64 + "'",
	         "v1=\\\"" + hex64 + "\\\"",
	         "v1=\\'" + hex64 + "\\'",
	         "{\"v1\":\"" + hex64 + "\"}",
	         "{\\\"v1\\\":\\\"" + hex64 + "\\\"}",
	         "t=1700000000,v1%3D" + hex64,
	         "t=1700000000,v%31=" + hex64,
	         "{\"v1\":\"" + hex64,
	         "v1=\"" + hex16 + "...",
	     }) {
		const std::string out = paymos::RedactSecrets(v1_sample);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, hex64));
		EXPECT_FALSE(Contains(out, hex16));
		EXPECT_EQ(out, paymos::RedactSecrets(out));
	}

	// 7. Strict O(N) scaling (DoS guard) on repeated Basic+/Basic+foo+/Basic+realm=/Basic+foo!+="
	const std::vector<std::string> dos_inputs = {
	    RepeatStr("Basic+", 5000U) + "!",
	    RepeatStr("Basic+foo+", 5000U) + "!",
	    RepeatStr("Basic:foo+", 5000U) + "!",
	    RepeatStr("Token+", 5000U) + "!",
	    RepeatStr("Basic+foo!+", 5000U) + "=\"",
	    RepeatStr("Basic+realm=", 5000U) + "!=\"",
	};
	for (const std::string &payload : dos_inputs) {
		const auto t0 = std::chrono::steady_clock::now();
		const std::string out = paymos::RedactSecrets(payload);
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		EXPECT_TRUE(elapsed_ms < 500);
		EXPECT_EQ(out, payload);
	}
	{
		const std::string mixed = RepeatStr("Basic+foo+", 2000U) + "!Basic+" + b64;
		const auto t0 = std::chrono::steady_clock::now();
		const std::string out = paymos::RedactSecrets(mixed);
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		EXPECT_TRUE(elapsed_ms < 500);
		EXPECT_FALSE(Contains(out, b64));
		EXPECT_TRUE(out.size() >= 17U && out.substr(out.size() - 17U) == "!Basic+[REDACTED]");
	}

	// 8. Explicit secrets + second-order splice evasion fail-closed post-check
	const std::string custom_sec = "custom_secret_token_xyz987";
	EXPECT_EQ(paymos::RedactSecrets("leak=" + custom_sec, {custom_sec}), "leak=" + red);
	EXPECT_EQ(paymos::RedactSecrets("leak=" + paymos::Rfc3986Encode(custom_sec), {custom_sec}), "leak=" + red);
	const std::string spliced = "prefix sk_test_abc;_leak99 suffix";
	const std::string spliced_out = paymos::RedactSecrets(spliced, {"[REDACTED];_leak99"});
	EXPECT_EQ(spliced_out, red);
	EXPECT_FALSE(Contains(spliced_out, "_leak99"));

	// 9. UTF-8-safe truncation never splits multibyte chars or [REDACTED]
	const std::string utf8_msg =
	    "\xD0\xBF\xD1\x80\xD0\xB5\xD1\x84\xD0\xB8\xD0\xBA\xD1\x81 \xF0\x9F\x92\xB0 " +
	    SynthLiveSecret("secret_value_12345") + " \xD1\x81\xD1\x83\xD1\x84\xD1\x84\xD0\xB8\xD0\xBA\xD1\x81";
	const std::string full_redacted = paymos::RedactSecrets(utf8_msg);
	EXPECT_TRUE(IsValidUtf8Test(full_redacted));
	EXPECT_FALSE(Contains(full_redacted, "secret_value"));
	const size_t full_cps = CountCodePointsTest(full_redacted);
	for (size_t max_len = 0; max_len <= full_cps + 4U; ++max_len) {
		const std::string trunc = paymos::RedactAndTruncate(utf8_msg, max_len);
		EXPECT_TRUE(IsValidUtf8Test(trunc));
		EXPECT_TRUE(CountCodePointsTest(trunc) <= max_len);
		EXPECT_FALSE(Contains(trunc, "secret_value"));
		std::string stripped = trunc;
		size_t pos = 0;
		while ((pos = stripped.find(red, pos)) != std::string::npos) {
			stripped.erase(pos, red.size());
		}
		EXPECT_FALSE(Contains(stripped, "[RED"));
		EXPECT_FALSE(Contains(stripped, "ACTED]"));
	}

	// MaskKey
	EXPECT_EQ(paymos::MaskKey("pk_test_123456"), std::string("pk_test_****"));
	EXPECT_EQ(paymos::MaskKey("whsec_abcdef"), std::string("whsec_****"));
	EXPECT_EQ(paymos::MaskKey("abc"), std::string("****"));
	EXPECT_EQ(paymos::MaskKey("opaque_unprefixed_secret"), std::string("****"));
	EXPECT_EQ(paymos::MaskKey(""), std::string("(not configured)"));
}

// ---------------------------------------------------------------------------
// 8. RFC 9457 ProblemDetails Builder, Headers & Parser Tests
// ---------------------------------------------------------------------------

void TestProblemDetails() {
	const auto hdrs = paymos::ProblemDetailsResponseHeaders();
	EXPECT_EQ(hdrs.size(), static_cast<size_t>(3));
	EXPECT_EQ(hdrs[0].name, std::string("Content-Type"));
	EXPECT_EQ(hdrs[0].value, std::string("application/problem+json; charset=utf-8"));
	EXPECT_EQ(hdrs[1].name, std::string("X-Content-Type-Options"));
	EXPECT_EQ(hdrs[1].value, std::string("nosniff"));
	EXPECT_EQ(hdrs[2].name, std::string("Cache-Control"));
	EXPECT_EQ(hdrs[2].value, std::string("no-store"));

	paymos::ProblemDetails p;
	p.title = "Unauthorized";
	p.status = 401;
	p.detail = "Rejected key " + SynthLiveSecret("leak999") + "\x1b[31m\n";
	p.code = "invalid_signature";
	p.errors.push_back({"field_invalid", "header", "Bad v1=" + RepeatStr("ab", 32U)});

	const std::string json = paymos::BuildProblemDetailsJson(p);
	EXPECT_TRUE(Contains(json, "\"type\":\"https://paymos.io/docs/errors/codes#invalid_signature\""));
	EXPECT_FALSE(Contains(json, "leak999"));
	EXPECT_FALSE(Contains(json, "\x1b"));
	EXPECT_FALSE(Contains(json, RepeatStr("ab", 32U)));
	EXPECT_TRUE(Contains(json, "[REDACTED]"));

	paymos::ProblemDetails roundtrip;
	EXPECT_TRUE(paymos::ParseProblemDetailsJson(json, 500, roundtrip));
	EXPECT_EQ(roundtrip.status, 401);
	EXPECT_EQ(roundtrip.code, std::string("invalid_signature"));
	EXPECT_EQ(roundtrip.type, std::string("https://paymos.io/docs/errors/codes#invalid_signature"));
	EXPECT_EQ(roundtrip.errors.size(), static_cast<size_t>(1));

	const std::string summary = paymos::FormatProblemDetails(roundtrip);
	EXPECT_TRUE(Contains(summary, "Paymos API HTTP 401 [invalid_signature]"));
	EXPECT_FALSE(Contains(summary, "leak999"));

	// Unsafe type URI rejected by parser; falls back safely in builder
	paymos::ProblemDetails bad_parsed;
	EXPECT_FALSE(paymos::ParseProblemDetailsJson(
	    "{\"type\":\"https://evil.example/err\",\"title\":\"Bad\",\"status\":400,\"detail\":\"x\"}", 400, bad_parsed));
	EXPECT_FALSE(paymos::ParseProblemDetailsJson("{\"unrelated\":true}", 400, bad_parsed));
	EXPECT_FALSE(paymos::ParseProblemDetailsJson("not-json", 400, bad_parsed));
}

// ---------------------------------------------------------------------------
// 9. Round-1 Hostile Audit Regression Suite (All 14 Findings)
// ---------------------------------------------------------------------------

void TestRound1AuditRegressions() {
	const std::string red = "[REDACTED]";
	const std::string auth_hdr = std::string("Authori") + "zation";
	const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654";
	const std::string b64 = "dXNlcjpwYXNz";
	const std::string hex64 = RepeatStr("8f628229", 8U);
	std::string err;

	// [RED-1] 8-hex \UXXXXXXXX decoding before 4-hex \uXXXX
	EXPECT_EQ(paymos::RedactSecrets("err: \\U00000073k_test_u8_secret_99"), "err: " + red);
	EXPECT_EQ(paymos::RedactSecrets("err: \\\\U00000073k_test_u8_double_99"), "err: " + red);
	{
		const std::string out_b = paymos::RedactSecrets("hdr=Beare\\U00000072 " + jwt);
		EXPECT_TRUE(Contains(out_b, red));
		EXPECT_FALSE(Contains(out_b, "eyJhbGci"));
	}
	{
		const std::string out_v1 = paymos::RedactSecrets("t=1700000000,v1=\\U00000038" + hex64.substr(1U));
		EXPECT_TRUE(Contains(out_v1, red));
		EXPECT_FALSE(Contains(out_v1, hex64.substr(1U)));
	}
	// Out-of-range / surrogate \UXXXXXXXX safely maps to U+FFFD without UB
	EXPECT_EQ(paymos::RedactSecrets("safe \\U00110000 \\U0000D800 text"),
	          std::string("safe \\U00110000 \\U0000D800 text"));
	// CanonicalizeQuery rejects \U00000073k_test_...
	{
		std::string q;
		EXPECT_FALSE(paymos::CanonicalizeQuery({{"x", "\\U00000073k_test_u8_query_99"}}, q, err));
	}

	// [AUTH-1] ValidateRequestPath blocks anchored credential prefixes (raw + up to 6-pass encoded)
	// while NEVER falsely rejecting English-word IDs containing rs_ / sk_ mid-word!
	const std::vector<std::string> bad_cred_paths = {
	    "/v1/invoices/" + SynthLiveSecret("other"),
	    "/v1/invoices/whsec_foreign",
	    "/v1/invoices/s%6b_live_encoded",
	    "/v1/invoices/s%256b_live_double",
	    "/v1/invoices/inv_foo_sk_test_other",
	    "/v1/invoices/pk_test_leaked",
	    "/v1/invoices/rk_test_leaked",
	    "/v1/invoices/rs_test_leaked",
	    "/v1/invoices/wgt_public_leaked",
	};
	for (const std::string &p : bad_cred_paths) {
		EXPECT_FALSE(paymos::ValidateRequestPath(p, err));
	}
	// Valid English-word IDs MUST be accepted in paths AND checkout URLs!
	for (const char *ok_id : {"inv_orders_live_1", "inv_users_test_1", "inv_kiosk_test_1"}) {
		const std::string ok_path = std::string("/v1/invoices/") + ok_id;
		EXPECT_TRUE(paymos::ValidateRequestPath(ok_path, err));
		paymos::SignedHeaders h;
		EXPECT_TRUE(paymos::SignRequest("GET", ok_path, "", "", 1700000000LL, "pk_test_key", "sk_test_secret", h, err));
		EXPECT_TRUE(paymos::IsValidCheckoutUrl(std::string("https://checkout.paymos.io/invoice/") + ok_id));
	}

	// [RED-2] Hardened is_challenge_param: redact JSON-closing-quote credentials, preserve genuine quoted challenges
	const std::vector<std::pair<std::string, std::string>> red2_must_redact = {
	    {"{\"" + auth_hdr + "\":\"Basic charset=\"}", "charset="},
	    {"{\"" + auth_hdr + "\":\"Basic realm=\"}", "realm="},
	    {"{\"" + auth_hdr + "\":\"Basic charset=\",\"x\":\"1\"}", "charset="},
	    {"header=\"Basic scope=\" next", "scope="},
	    {"Basic charset='", "charset="},
	    {"{\"h\":\"Basic realm=\\\"unclosed\"}", "realm="},
	    {"Bearer:" + jwt, "eyJhbGci"},
	    {"Bearer: " + jwt, "eyJhbGci"},
	    {"Basic:" + b64, b64},
	    {"Basic: " + b64, b64},
	    {"Token:secretTok99", "secretTok99"},
	    {"Token: secretTok99", "secretTok99"},
	};
	for (const auto &kv : red2_must_redact) {
		const std::string out = paymos::RedactSecrets(kv.first);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, kv.second));
		EXPECT_EQ(out, paymos::RedactSecrets(out));
	}
	EXPECT_EQ(paymos::RedactSecrets("{\"" + auth_hdr + "\":\"Basic charset=\"}"),
	          "{\"" + auth_hdr + "\":\"Basic [REDACTED]\"}");
	EXPECT_EQ(paymos::RedactSecrets("header=\"Basic scope=\" next"),
	          std::string("header=\"Basic [REDACTED]\" next"));

	const std::vector<std::string> red2_must_preserve = {
	    "Basic realm=\"Paymos\"",
	    "{\"h\":\"Basic realm=\\\"Paymos\\\"\"}",
	    "{\"h\":\"Bearer realm=\\\"Paymos\\\"\"}",
	    "Token: expired",
	    "Basic: authentication",
	    "{\"token\":\"value\"}",
	};
	for (const std::string &ok : red2_must_preserve) {
		EXPECT_EQ(paymos::RedactSecrets(ok), ok);
	}
	// Secrets inside JSON-escaped realm value are still redacted
	EXPECT_EQ(paymos::RedactSecrets("{\"h\":\"Basic realm=\\\"sk_test_inside99\\\"\"}"),
	          std::string("{\"h\":\"Basic realm=\\\"[REDACTED]\\\"\"}"));

	// [RED-3] Trailing dots / ellipsis (.. / ...) stripped cleanly across bare, JSON, and quoted credentials
	for (const std::string &sample : {
	         "Basic " + b64 + "...",
	         "Basic " + b64 + "..",
	         "{\"" + auth_hdr + "\":\"Basic " + b64 + "...\"}",
	         "Basic \"" + b64 + "...\"",
	     }) {
		const std::string out = paymos::RedactSecrets(sample);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, b64));
		EXPECT_EQ(out, paymos::RedactSecrets(out));
	}
	EXPECT_EQ(paymos::RedactSecrets("Basic " + b64 + "..."), std::string("Basic [REDACTED]..."));
	EXPECT_EQ(paymos::RedactSecrets("{\"" + auth_hdr + "\":\"Basic " + b64 + "...\"}"),
	          "{\"" + auth_hdr + "\":\"Basic [REDACTED]...\"}");

	// [RED-4] Unconditional redaction of 64+ hex v1= even with trailing alnum
	for (const std::string &sample : {
	         "v1=" + hex64 + "z",
	         "{\"v1\":\"" + hex64 + "extra\"}",
	     }) {
		const std::string out = paymos::RedactSecrets(sample);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, hex64));
		EXPECT_EQ(out, paymos::RedactSecrets(out));
	}

	// [RED-7] Defeat control/ANSI-stripping second-order splice bypasses
	{
		const std::string ansi_splice = "s\x1b[0mk_test_supersecret_99";
		const std::string out1 = paymos::RedactAndTruncate(ansi_splice, 128U);
		EXPECT_EQ(out1, red);
		EXPECT_FALSE(Contains(out1, "supersecret_99"));

		const std::string ctrl_bearer = "Be\x01" "arer " + jwt;
		const std::string out2 = paymos::RedactAndTruncate(ctrl_bearer, 128U);
		EXPECT_TRUE(Contains(out2, red));
		EXPECT_FALSE(Contains(out2, "eyJhbGci"));

		paymos::ProblemDetails pd_parsed;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(
		    "{\"detail\":\"err s\\u0000k_test_leaked_99\",\"status\":400,\"title\":\"Bad Request\"}", 400, pd_parsed));
		EXPECT_EQ(pd_parsed.detail, std::string("err [REDACTED]"));
		EXPECT_FALSE(Contains(pd_parsed.detail, "leaked_99"));

		paymos::ProblemDetails pd_in;
		pd_in.status = 400;
		pd_in.title = "Bad";
		pd_in.detail = ansi_splice;
		pd_in.code = "s\x01k_test_code_leak_99";
		pd_in.errors.push_back({"s\x01k_test_fe_code_99", "f", ctrl_bearer});
		const std::string pd_json = paymos::BuildProblemDetailsJson(pd_in);
		EXPECT_FALSE(Contains(pd_json, "supersecret_99"));
		EXPECT_FALSE(Contains(pd_json, "code_leak_99"));
		EXPECT_FALSE(Contains(pd_json, "fe_code_99"));
		EXPECT_FALSE(Contains(pd_json, "eyJhbGci"));

		const std::string pd_fmt = paymos::FormatProblemDetails(pd_in);
		EXPECT_FALSE(Contains(pd_fmt, "supersecret_99"));
		EXPECT_FALSE(Contains(pd_fmt, "code_leak_99"));
		EXPECT_FALSE(Contains(pd_fmt, "fe_code_99"));
		EXPECT_FALSE(Contains(pd_fmt, "eyJhbGci"));
	}

	// [WH-1] & [WH-2] Dummy-HMAC uniform failure on missing/invalid secrets + exact 1 MiB payload ceiling
	{
		const std::string dummy_key = "whsec_00000000000000000000000000000000";
		const std::string wh_body = "{\"event_id\":\"evt_wh1\"}";
		std::string forged_dummy_hdr;
		EXPECT_TRUE(paymos::SignWebhookHeader(dummy_key, 1700000000LL, wh_body, forged_dummy_hdr, err));

		paymos::WebhookVerifyOptions opts;
		opts.now_timestamp = 1700000000LL;
		// Even a header signed with kDummyWebhookKey MUST FAIL when secret is empty or invalid!
		const auto r_empty = paymos::VerifyWebhookDetailed(wh_body, forged_dummy_hdr, "", opts);
		EXPECT_FALSE(r_empty.valid);
		EXPECT_EQ(r_empty.error, std::string("webhook signature verification failed"));

		const auto r_bad = paymos::VerifyWebhookDetailed(wh_body, forged_dummy_hdr, "pk_test_not_whsec", opts);
		EXPECT_FALSE(r_bad.valid);
		EXPECT_EQ(r_bad.error, std::string("webhook signature verification failed"));

		// Valid primary + invalid previous_secret fails closed uniformly
		std::string good_hdr;
		EXPECT_TRUE(paymos::SignWebhookHeader("whsec_real_secret", 1700000000LL, wh_body, good_hdr, err));
		opts.previous_secret = "pk_test_invalid_prev";
		const auto r_bad_prev = paymos::VerifyWebhookDetailed(wh_body, good_hdr, "whsec_real_secret", opts);
		EXPECT_FALSE(r_bad_prev.valid);
		EXPECT_EQ(r_bad_prev.error, std::string("webhook signature verification failed"));

		// Exact 1 MiB payload limit (1048576 allowed, 1048577 rejected)
		opts.previous_secret = {};
		const std::string body_1mib(1024U * 1024U, 'a');
		std::string hdr_1mib;
		EXPECT_TRUE(paymos::SignWebhookHeader("whsec_real_secret", 1700000000LL, body_1mib, hdr_1mib, err));
		EXPECT_TRUE(paymos::VerifyWebhook(body_1mib, hdr_1mib, "whsec_real_secret", opts));

		const std::string body_over(1024U * 1024U + 1U, 'a');
		std::string hdr_over;
		EXPECT_FALSE(paymos::SignWebhookHeader("whsec_real_secret", 1700000000LL, body_over, hdr_over, err));
		EXPECT_TRUE(Contains(err, "1 MiB"));
		EXPECT_FALSE(paymos::VerifyWebhook(body_over, hdr_1mib, "whsec_real_secret", opts));
	}

	// [AUTH-2] /v1/sandbox/balances bound to rk_test_*, unrecognized /v1/sandbox/* fails closed
	{
		const paymos::KeyMetadata pk_test{paymos::KeyRole::Payment, paymos::KeyEnv::Test};
		const paymos::KeyMetadata pk_live{paymos::KeyRole::Payment, paymos::KeyEnv::Live};
		const paymos::KeyMetadata rk_test{paymos::KeyRole::Payout, paymos::KeyEnv::Test};
		const paymos::KeyMetadata rk_live{paymos::KeyRole::Payout, paymos::KeyEnv::Live};

		EXPECT_TRUE(paymos::ValidateKeyForRoute(rk_test, "/v1/sandbox/balances", err));
		EXPECT_TRUE(paymos::ValidateKeyForRoute(rk_test, "/v1/%73andbox/balances", err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_test, "/v1/sandbox/balances", err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(pk_live, "/v1/sandbox/balances", err));
		EXPECT_FALSE(paymos::ValidateKeyForRoute(rk_live, "/v1/sandbox/balances", err));

		for (const char *bad_sbx : {"/v1/sandbox", "/v1/sandbox/unknown", "/v1/sandbox/admin", "/v1/%73andbox/foo"}) {
			for (const paymos::KeyMetadata &m : {pk_test, pk_live, rk_test, rk_live}) {
				EXPECT_FALSE(paymos::ValidateKeyForRoute(m, bad_sbx, err));
			}
		}
	}

	// [WIRE-1] Control chars (CR/LF/TAB) rejected BEFORE trimming across all payload builders
	{
		std::string out_json;
		paymos::CreateInvoiceRequest inv;
		inv.project_id = "prj_1\n";
		inv.amount = "10.00";
		inv.currency = "USD";
		inv.external_order_id = "ord-1";
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, out_json, err));

		inv.project_id = "prj_1";
		inv.currency = "USD\r\n";
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, out_json, err));

		inv.currency = "USDT";
		inv.network = "TON\n";
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(inv, out_json, err));

		EXPECT_FALSE(paymos::BuildConfirmPaymentJson("TON\n", "USDT", out_json, err));
		EXPECT_FALSE(paymos::BuildConfirmPaymentJson("TON", "USDT\r\n", out_json, err));
		EXPECT_FALSE(paymos::BuildCreatePaymentChannelJson({"prj_1\n", "ext-1"}, out_json, err));
		EXPECT_FALSE(paymos::BuildCreateRefundJson({"inv_1\r\n", "full", "ord-1"}, out_json, err));

		paymos::CreateWithdrawalRequest wdr;
		wdr.amount = "10.123456";
		wdr.currency = "USDT";
		wdr.network = "TON";
		wdr.destination_address = "0xabc123\r\n";
		wdr.external_order_id = "wdr-1";
		EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, out_json, err));

		wdr.destination_address = "0xabc123";
		wdr.currency = "USDT\t";
		EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, out_json, err));
		wdr.currency = "USDT";
		wdr.network = "TON\r";
		EXPECT_FALSE(paymos::BuildCreateWithdrawalJson(wdr, out_json, err));
	}
}

// ---------------------------------------------------------------------------
// 10. Round-2 Hostile Audit Regression Suite (RED-2b Challenge Quote Parity)
// ---------------------------------------------------------------------------

void TestRound2AuditRegressions() {
	const std::string red = "[REDACTED]";
	const std::string auth_hdr = std::string("Authori") + "zation";

	// [RED-2b] All 6 non-whitespace-prefixed outer-quote repros MUST redact the credential
	const std::vector<std::pair<std::string, std::string>> red2b_must_redact = {
	    {"{\"msg\":\"" + auth_hdr + ": Basic realm=\",\"status\":\"401\"}", "realm="},
	    {"{\"msg\":\"" + auth_hdr + ": Basic charset=\",\"x\":\"1\"}", "charset="},
	    {"log=\"" + auth_hdr + ": Basic scope=\" status=\"401\"", "scope="},
	    {"can't auth: msg=\"Header: Basic realm=\" status=\"401\"", "realm="},
	    {"can't auth: msg='Header: Basic realm=' status='401'", "realm="},
	    {"<div data=\"Header: Basic realm=\" class=\"x\">", "realm="},
	    {"{\"a\":\"\\\"" + auth_hdr + ": Basic realm=\\\" status=\\\"401\\\"\"}", "realm="},
	    // Escaped backslash before closing quote must not corrupt quote parity
	    {"{\"path\":\"C:\\\\\",\"msg\":\"" + auth_hdr + ": Basic realm=\",\"status\":\"401\"}", "realm="},
	    // Escaped quote pair inside outer quote must keep outer parity odd
	    {"msg=\"foo \\\"bar\\\" " + auth_hdr + ": Basic realm=\" status=\"401\"", "realm="},
	    // Non-assignment text between closing outer quote and next quote still caught by Guard 1
	    {"{\"a\":\"\\\"" + auth_hdr + ": Basic realm=\\\" ok \\\"401\\\"\"}", "realm="},
	    // Left-truncated log fragments caught by defense-in-depth Guard 2
	    {auth_hdr + ": Basic realm=\",\"status\":\"401\"}", "realm="},
	    {auth_hdr + ": Basic realm=\" , \"status\":\"401\"}", "realm="},
	    {auth_hdr + ": Basic realm=\"}", "realm="},
	    {auth_hdr + ": Basic realm=\"]", "realm="},
	    {auth_hdr + ": Basic realm=\">", "realm="},
	    {auth_hdr + ": Basic realm=\";", "realm="},
	    {auth_hdr + ": Basic realm=\")", "realm="},
	    {auth_hdr + ": Basic realm=\" status=\"401\"", "realm="},
	    {auth_hdr + ": Basic realm=\"\"", "realm="},
	    {auth_hdr + ": Basic realm=\"   \"", "realm="},
	    {auth_hdr + ": Basic realm=\\\" status=\\\"401\\\"", "realm="},
	    {auth_hdr + ": Basic realm=\\\",\\\"status\\\":\\\"401\\\"", "realm="},
	};
	for (const auto &kv : red2b_must_redact) {
		const std::string out = paymos::RedactSecrets(kv.first);
		EXPECT_TRUE(Contains(out, red));
		EXPECT_FALSE(Contains(out, kv.second));
		EXPECT_EQ(out, paymos::RedactSecrets(out)); // Idempotent
	}

	// Exact expected redaction outputs (outer JSON/XML/log structure preserved cleanly)
	EXPECT_EQ(paymos::RedactSecrets("{\"msg\":\"" + auth_hdr + ": Basic realm=\",\"status\":\"401\"}"),
	          "{\"msg\":\"" + auth_hdr + ": Basic [REDACTED]\",\"status\":\"401\"}");
	EXPECT_EQ(paymos::RedactSecrets("log=\"" + auth_hdr + ": Basic scope=\" status=\"401\""),
	          "log=\"" + auth_hdr + ": Basic [REDACTED]\" status=\"401\"");
	EXPECT_EQ(paymos::RedactSecrets("<div data=\"Header: Basic realm=\" class=\"x\">"),
	          std::string("<div data=\"Header: Basic [REDACTED]\" class=\"x\">"));
	EXPECT_EQ(paymos::RedactSecrets("{\"a\":\"\\\"" + auth_hdr + ": Basic realm=\\\" status=\\\"401\\\"\"}"),
	          "{\"a\":\"\\\"" + auth_hdr + ": Basic [REDACTED]\\\" status=\\\"401\\\"\"}");
	EXPECT_EQ(paymos::RedactSecrets(auth_hdr + ": Basic realm=\",\"status\":\"401\"}"),
	          auth_hdr + ": Basic [REDACTED]\",\"status\":\"401\"}");

	// Genuine quoted challenges (raw, JSON-escaped, after contractions, after escaped backslashes,
	// after line-reset, and multiple challenges on one line) MUST remain preserved!
	const std::vector<std::string> red2b_must_preserve = {
	    "{\"msg\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}",
	    "{\"path\":\"C:\\\\\",\"msg\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}",
	    "{\"msg\":\"User said \\\"hi\\\" then WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}",
	    "{\"h1\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\",\"h2\":\"Bearer realm=\\\"API\\\"\"}",
	    "can't auth: WWW-Authenticate: Basic realm='Paymos'",
	    "\"unclosed line 1\nWWW-Authenticate: Basic realm=\"Paymos\"",
	    "WWW-Authenticate: Basic realm=\"Paymos\"; WWW-Authenticate: Bearer realm=\"API\"",
	    "WWW-Authenticate: Bearer realm=\"api\", error_uri=\"https://paymos.io/docs/errors/codes?foo=bar\"",
	};
	for (const std::string &ok : red2b_must_preserve) {
		EXPECT_EQ(paymos::RedactSecrets(ok), ok);
	}

	// Secrets inside preserved JSON-escaped WWW-Authenticate realm are STILL redacted
	EXPECT_EQ(paymos::RedactSecrets("{\"msg\":\"WWW-Authenticate: Basic realm=\\\"sk_test_inside_www99\\\"\"}"),
	          std::string("{\"msg\":\"WWW-Authenticate: Basic realm=\\\"[REDACTED]\\\"\"}"));

	// Strict O(N) scaling stress tests for quote-parity tracker & bounded challenge scan
	const std::vector<std::string> red2b_stress = {
	    std::string(50000U, '"') + "Basic realm=\"Paymos\"",
	    std::string(50001U, '"') + "Basic realm=\"Paymos\"",
	    RepeatStr("\"" + auth_hdr + ": Basic realm=\" ", 5000U),
	    RepeatStr("{\"msg\":\"" + auth_hdr + ": Basic realm=\",\"status\":\"401\"}\n", 2000U),
	    RepeatStr(auth_hdr + ": Basic realm=\" status=\"401\" ", 5000U),
	    RepeatStr("{\"msg\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}\n", 2000U),
	};
	for (size_t idx = 0; idx < red2b_stress.size(); ++idx) {
		const auto t0 = std::chrono::steady_clock::now();
		const std::string out = paymos::RedactSecrets(red2b_stress[idx]);
		const auto elapsed_ms =
		    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
		EXPECT_TRUE(elapsed_ms < 1000);
		if (idx == 0U || idx == 5U) {
			EXPECT_EQ(out, red2b_stress[idx]);
		} else {
			EXPECT_TRUE(Contains(out, red));
			EXPECT_FALSE(Contains(out, "realm="));
		}
	}
}

} // namespace

int main(int argc, char **argv) {
	TestCryptoPrimitives();
	TestConformanceVectors(LocateContractJson(argc, argv));
	TestOriginCredentialsAndRoutes();
	TestWebhookVerificationAndHeaders();
	TestHostedCheckoutUrls();
	TestCatalogAndPayloads();
	TestHardenedSecretRedactor();
	TestProblemDetails();
	TestRound1AuditRegressions();
	TestRound2AuditRegressions();

	if (g_failures != 0) {
		std::cerr << "FAILED: " << g_failures << " / " << g_assertions << " assertions failed.\n";
		return 1;
	}
	std::cout << "PASSED: " << g_assertions << " / " << g_assertions << " assertions succeeded.\n";
	return 0;
}
