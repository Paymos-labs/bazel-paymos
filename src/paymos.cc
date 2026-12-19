#include "paymos/paymos.h"

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace paymos {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

constexpr size_t kMaxCredentialBytes = 256;
constexpr size_t kMaxMethodLength = 32;
constexpr size_t kMaxUrlLength = 2048;
constexpr size_t kMaxQueryLength = 4096;
constexpr size_t kMaxResourceIdLength = 128;
constexpr size_t kMaxWebhookHeaderBytes = 8192;
constexpr size_t kMaxWebhookSegments = 32;
constexpr size_t kMaxWebhookSignatures = 16;
constexpr size_t kMaxWebhookPayloadBytes = 1U * 1024U * 1024U;
constexpr size_t kMaxProductsPerInvoice = 50;
constexpr size_t kMaxInvoiceOrderIdUtf16 = 128;
constexpr size_t kMaxPaymentChannelExtIdUtf16 = 128;
constexpr size_t kMaxRefundOrderIdUtf16 = 200;
constexpr size_t kMaxWithdrawalOrderIdUtf16 = 200;
constexpr size_t kMaxClientIdUtf16 = 200;
constexpr size_t kMaxProductTitleScalars = 200;
constexpr size_t kMaxProductDescriptionScalars = 2000;
constexpr size_t kMaxCancelReasonScalars = 500;
constexpr size_t kMaxDestinationAddressBytes = 256;
constexpr size_t kMaxProblemJsonBytes = 65536;
constexpr size_t kMaxProblemErrors = 50;
constexpr size_t kMaxJsonNestingDepth = 16;
constexpr size_t kMinExplicitSecretLength = 6;
constexpr size_t kMaxChallengeParamLen = 17; // "error_description"
constexpr size_t kMaxChallengeParamValueLen = 256;
constexpr size_t kMaxStopwordLen = 14;       // "authentication"

constexpr std::string_view kUniformWebhookError = "webhook signature verification failed";
constexpr std::string_view kRedactedPlaceholder = "[REDACTED]";
constexpr std::string_view kRedactedUpper = "[REDACTED]";
constexpr std::string_view kErrorCodesBaseUrl = "https://paymos.io/docs/errors/codes#";

inline size_t MinSize(size_t a, size_t b) {
	return (a < b) ? a : b;
}

inline uint32_t RotR(uint32_t value, uint32_t bits) {
	return (value >> bits) | (value << (32U - bits));
}

void SecureZero(void *ptr, size_t len) {
	volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
	for (size_t i = 0; i < len; ++i) {
		p[i] = 0;
	}
}

inline char AsciiToLower(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c + ('a' - 'A'));
	}
	return c;
}

inline char AsciiToUpper(char c) {
	if (c >= 'a' && c <= 'z') {
		return static_cast<char>(c - ('a' - 'A'));
	}
	return c;
}

inline bool IsAsciiLower(uint32_t cp) {
	return cp >= 'a' && cp <= 'z';
}

inline bool IsAsciiUpper(uint32_t cp) {
	return cp >= 'A' && cp <= 'Z';
}

inline bool IsAsciiDigit(uint32_t cp) {
	return cp >= '0' && cp <= '9';
}

inline bool IsAsciiAlpha(uint32_t cp) {
	return IsAsciiLower(cp) || IsAsciiUpper(cp);
}

inline bool IsAsciiAlnum(uint32_t cp) {
	return IsAsciiAlpha(cp) || IsAsciiDigit(cp);
}

inline bool IsAsciiSpace(uint32_t cp) {
	return cp == 0x20U || (cp >= 0x09U && cp <= 0x0DU);
}

inline bool IsHexCode(uint32_t cp) {
	return (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'F') || (cp >= 'a' && cp <= 'f');
}

inline int HexValue(uint32_t cp) {
	if (cp >= '0' && cp <= '9') {
		return static_cast<int>(cp - '0');
	}
	if (cp >= 'A' && cp <= 'F') {
		return 10 + static_cast<int>(cp - 'A');
	}
	if (cp >= 'a' && cp <= 'f') {
		return 10 + static_cast<int>(cp - 'a');
	}
	return -1;
}

inline bool IsDisallowedControlCode(uint32_t cp) {
	return cp <= 0x1FU || (cp >= 0x7FU && cp <= 0x9FU) || cp == 0x2028U || cp == 0x2029U;
}

bool HasPrefixAsciiFold(std::string_view s, std::string_view lower_prefix) {
	if (s.size() < lower_prefix.size()) {
		return false;
	}
	for (size_t i = 0; i < lower_prefix.size(); ++i) {
		if (AsciiToLower(s[i]) != lower_prefix[i]) {
			return false;
		}
	}
	return true;
}

bool EqualsAsciiFold(std::string_view s, std::string_view lower_target) {
	if (s.size() != lower_target.size()) {
		return false;
	}
	return HasPrefixAsciiFold(s, lower_target);
}

bool ContainsAsciiFold(std::string_view haystack, std::string_view lower_needle) {
	if (lower_needle.empty()) {
		return true;
	}
	if (haystack.size() < lower_needle.size()) {
		return false;
	}
	const size_t limit = haystack.size() - lower_needle.size();
	for (size_t i = 0; i <= limit; ++i) {
		bool match = true;
		for (size_t j = 0; j < lower_needle.size(); ++j) {
			if (AsciiToLower(haystack[i + j]) != lower_needle[j]) {
				match = false;
				break;
			}
		}
		if (match) {
			return true;
		}
	}
	return false;
}

//! Decode one RFC 3629 UTF-8 code point starting at s[pos].
//! Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), and code points > U+10FFFF.
bool DecodeUtf8CodePoint(std::string_view s, size_t pos, uint32_t &out_cp, size_t &out_len) {
	const size_t n = s.size();
	if (pos >= n) {
		return false;
	}
	const uint8_t b0 = static_cast<uint8_t>(s[pos]);
	if (b0 <= 0x7FU) {
		out_cp = b0;
		out_len = 1U;
		return true;
	}
	if (b0 >= 0xC2U && b0 <= 0xDFU) {
		if (n - pos < 2U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		if ((b1 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) | static_cast<uint32_t>(b1 & 0x3FU);
		out_len = 2U;
		return true;
	}
	if (b0 == 0xE0U) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if (b1 < 0xA0U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if ((b0 >= 0xE1U && b0 <= 0xECU) || (b0 >= 0xEEU && b0 <= 0xEFU)) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if (b0 == 0xEDU) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if (b1 < 0x80U || b1 > 0x9FU || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if (b0 == 0xF0U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if (b1 < 0x90U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	if (b0 >= 0xF1U && b0 <= 0xF3U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	if (b0 == 0xF4U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if (b1 < 0x80U || b1 > 0x8FU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	return false;
}

void AppendUtf8CodePoint(std::string &out, uint32_t cp) {
	if (cp <= 0x7FU) {
		out.push_back(static_cast<char>(cp));
	} else if (cp <= 0x7FFU) {
		out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	} else if (cp <= 0xFFFFU) {
		out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	} else {
		out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	}
}

std::string SafeUtf8(std::string_view s) {
	std::string out;
	out.reserve(s.size());
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			out.append(s.data() + i, seq_len);
			i += seq_len;
		} else {
			AppendUtf8CodePoint(out, 0xFFFDU);
			++i;
		}
	}
	return out;
}

bool IsValidUtf8(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return false;
		}
		i += seq_len;
	}
	return true;
}

bool HasControlOrC1(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return true;
		}
		if (IsDisallowedControlCode(cp)) {
			return true;
		}
		i += seq_len;
	}
	return false;
}

bool IsUnicodeWhitespace(uint32_t cp) {
	return cp == 0x20U || (cp >= 0x09U && cp <= 0x0DU) || cp == 0x85U || cp == 0xA0U || cp == 0x1680U ||
	       (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U || cp == 0x2029U || cp == 0x202FU || cp == 0x205FU ||
	       cp == 0x3000U || cp == 0xFEFFU;
}

bool HasWhitespaceOrControl(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return true;
		}
		if (IsDisallowedControlCode(cp) || IsUnicodeWhitespace(cp)) {
			return true;
		}
		i += seq_len;
	}
	return false;
}

bool IsPrintableAsciiOnly(std::string_view s) {
	for (char c : s) {
		const uint8_t b = static_cast<uint8_t>(c);
		if (b < 0x21U || b > 0x7EU) {
			return false;
		}
	}
	return true;
}

std::string_view TrimAsciiSpaces(std::string_view s) {
	size_t start = 0;
	while (start < s.size() && IsAsciiSpace(static_cast<uint8_t>(s[start]))) {
		++start;
	}
	size_t end = s.size();
	while (end > start && IsAsciiSpace(static_cast<uint8_t>(s[end - 1U]))) {
		--end;
	}
	return s.substr(start, end - start);
}

bool CountUtf8Metrics(std::string_view s, size_t &out_scalars, size_t &out_utf16_units) {
	out_scalars = 0;
	out_utf16_units = 0;
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return false;
		}
		++out_scalars;
		out_utf16_units += (cp > 0xFFFFU) ? 2U : 1U;
		i += seq_len;
	}
	return true;
}

bool DecodeHexDigit(char c, uint8_t &out) {
	const int v = HexValue(static_cast<uint8_t>(c));
	if (v < 0) {
		return false;
	}
	out = static_cast<uint8_t>(v);
	return true;
}

bool DecodeLowerHex32(std::string_view hex, std::array<uint8_t, kSha256DigestSize> &out) {
	if (hex.size() != kSha256DigestSize * 2U) {
		return false;
	}
	for (size_t i = 0; i < kSha256DigestSize; ++i) {
		const char hi = hex[i * 2U];
		const char lo = hex[i * 2U + 1U];
		uint8_t hi_val = 0;
		uint8_t lo_val = 0;
		if (hi >= '0' && hi <= '9') {
			hi_val = static_cast<uint8_t>(hi - '0');
		} else if (hi >= 'a' && hi <= 'f') {
			hi_val = static_cast<uint8_t>(10 + (hi - 'a'));
		} else {
			return false;
		}
		if (lo >= '0' && lo <= '9') {
			lo_val = static_cast<uint8_t>(lo - '0');
		} else if (lo >= 'a' && lo <= 'f') {
			lo_val = static_cast<uint8_t>(10 + (lo - 'a'));
		} else {
			return false;
		}
		out[i] = static_cast<uint8_t>((hi_val << 4U) | lo_val);
	}
	return true;
}

bool ParsePositiveInt64Strict(std::string_view text, int64_t max_val, int64_t &out_value) {
	if (text.empty() || text.size() > 19U || text[0] == '0') {
		return false;
	}
	int64_t acc = 0;
	for (char c : text) {
		if (c < '0' || c > '9') {
			return false;
		}
		const int64_t digit = static_cast<int64_t>(c - '0');
		if (acc > (max_val - digit) / 10) {
			return false;
		}
		acc = acc * 10 + digit;
	}
	if (acc <= 0 || acc > max_val) {
		return false;
	}
	out_value = acc;
	return true;
}

bool NormalizeAsciiAlnumUpper(std::string_view input, char *buf, size_t max_len, size_t &out_len) {
	if (input.empty() || input.size() > max_len) {
		return false;
	}
	for (size_t i = 0; i < input.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(input[i]);
		if (c >= 'a' && c <= 'z') {
			buf[i] = static_cast<char>(c - ('a' - 'A'));
		} else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			buf[i] = static_cast<char>(c);
		} else {
			return false;
		}
	}
	out_len = input.size();
	return true;
}

uint8_t ConstantTimeEqualByteMask(const uint8_t *a, const uint8_t *b, size_t length) {
	if (length == 0U) {
		return 1U;
	}
	if (a == nullptr || b == nullptr) {
		return 0U;
	}
	const volatile uint8_t *va = a;
	const volatile uint8_t *vb = b;
	volatile uint8_t diff = 0U;
	for (size_t i = 0; i < length; ++i) {
		diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(va[i] ^ vb[i]));
	}
	const uint32_t d = static_cast<uint32_t>(diff);
	return static_cast<uint8_t>(1U ^ ((d + 0xFFU) >> 8U));
}

// ---------------------------------------------------------------------------
// Strictly Linear O(N) Multi-Pass Mapped Escape Decoder & Secret Redactor
// ---------------------------------------------------------------------------

inline bool IsCredentialDelimiter(uint32_t cp) {
	switch (cp) {
	case '"':
	case '\'':
	case '`':
	case '<':
	case '>':
	case ',':
	case ';':
	case '(':
	case ')':
	case '[':
	case ']':
	case '{':
	case '}':
	case '\\':
	case '&':
		return true;
	default:
		return false;
	}
}

inline bool IsCredentialBodyChar(uint32_t cp) {
	if (cp <= 0x20U || cp >= 0x7FU) {
		return false;
	}
	return !IsCredentialDelimiter(cp);
}

inline bool IsAuthTokenChar(uint32_t cp) {
	return IsCredentialBodyChar(cp);
}

inline bool IsAuthSeparator(uint32_t cp) {
	return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == '\v' || cp == '\f' || cp == '+';
}

inline bool IsV1Whitespace(uint32_t cp) {
	return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == '\v' || cp == '\f';
}

inline bool IsBasicTokenChar(uint32_t cp) {
	return IsAsciiAlnum(cp) || cp == '+' || cp == '/' || cp == '=' || cp == ':' || cp == '-' || cp == '_';
}

inline bool IsDoubleTargetSingle(uint32_t cp) {
	return cp == '/' || cp == '"' || cp == '\'' || cp == 'n' || cp == 'r' || cp == 't' || cp == 'b' || cp == 'f';
}

inline bool DecodeJsonControlEscape(uint32_t cp, uint32_t &out_cp) {
	switch (cp) {
	case 'n':
		out_cp = '\n';
		return true;
	case 'r':
		out_cp = '\r';
		return true;
	case 't':
		out_cp = '\t';
		return true;
	case 'b':
		out_cp = '\b';
		return true;
	case 'f':
		out_cp = '\f';
		return true;
	default:
		return false;
	}
}

struct MappedView {
	std::string text;
	std::vector<uint32_t> cps;
	std::vector<size_t> orig_starts;
	std::vector<size_t> orig_ends;
	std::vector<size_t> cp_byte_offsets;
};

struct ByteSpan {
	size_t start = 0;
	size_t end = 0;
};

bool ValidPercentAt(const std::vector<uint32_t> &cps, size_t idx) {
	return idx + 2U < cps.size() && cps[idx] == '%' && IsHexCode(cps[idx + 1U]) && IsHexCode(cps[idx + 2U]);
}

bool NHexAt(const std::vector<uint32_t> &cps, size_t start_idx, size_t count) {
	if (start_idx + count > cps.size()) {
		return false;
	}
	for (size_t k = 0; k < count; ++k) {
		if (!IsHexCode(cps[start_idx + k])) {
			return false;
		}
	}
	return true;
}

uint32_t ParseHexSlice(const std::vector<uint32_t> &cps, size_t start, size_t count) {
	uint32_t val = 0;
	for (size_t k = 0; k < count; ++k) {
		val = (val << 4U) | static_cast<uint32_t>(HexValue(cps[start + k]));
	}
	return val;
}

//! Parse braced Unicode escape `{000...HEX}` with unbounded leading zeros in O(length).
bool ParseBracedUnicode(const std::vector<uint32_t> &cps, size_t brace_idx, size_t &out_close_brace,
                        uint32_t &out_cp) {
	const size_t len = cps.size();
	if (brace_idx >= len || cps[brace_idx] != '{') {
		return false;
	}
	size_t p = brace_idx + 1U;
	bool saw_zero = false;
	while (p < len && cps[p] == '0') {
		saw_zero = true;
		++p;
	}
	const size_t sig_start = p;
	size_t sig_digits = 0;
	while (p < len && sig_digits < 6U && IsHexCode(cps[p])) {
		++p;
		++sig_digits;
	}
	if ((!saw_zero && sig_digits == 0U) || p >= len || cps[p] != '}') {
		return false;
	}
	const uint32_t cp = (sig_digits == 0U) ? 0U : ParseHexSlice(cps, sig_start, sig_digits);
	if (cp > 0x10FFFFU) {
		return false;
	}
	out_close_brace = p;
	out_cp = cp;
	return true;
}

bool HasDecodableEscape(const std::vector<uint32_t> &cps) {
	const size_t len = cps.size();
	for (size_t i = 0; i < len; ++i) {
		const uint32_t ch = cps[i];
		if (ch == '%' && ValidPercentAt(cps, i)) {
			return true;
		}
		if (ch == '\\' && i + 1U < len) {
			const uint32_t nxt = cps[i + 1U];
			if (IsDoubleTargetSingle(nxt)) {
				return true;
			}
			if ((nxt == 'x' || nxt == 'X') && NHexAt(cps, i + 2U, 2U)) {
				return true;
			}
			size_t dummy_close = 0;
			uint32_t dummy_cp = 0;
			if ((nxt == 'U' && NHexAt(cps, i + 2U, 8U)) ||
			    ((nxt == 'u' || nxt == 'U') &&
			     (NHexAt(cps, i + 2U, 4U) || ParseBracedUnicode(cps, i + 2U, dummy_close, dummy_cp)))) {
				return true;
			}
			if (nxt == '\\' && i + 2U < len) {
				const uint32_t n2 = cps[i + 2U];
				if (IsDoubleTargetSingle(n2)) {
					return true;
				}
				if ((n2 == 'x' || n2 == 'X') && NHexAt(cps, i + 3U, 2U)) {
					return true;
				}
				if ((n2 == 'U' && NHexAt(cps, i + 3U, 8U)) ||
				    ((n2 == 'u' || n2 == 'U') &&
				     (NHexAt(cps, i + 3U, 4U) || ParseBracedUnicode(cps, i + 3U, dummy_close, dummy_cp)))) {
					return true;
				}
			}
		}
	}
	return false;
}

void FinalizeMappedViewText(MappedView &view) {
	view.text.clear();
	view.text.reserve(view.cps.size());
	view.cp_byte_offsets.clear();
	view.cp_byte_offsets.reserve(view.cps.size() + 1U);
	for (uint32_t cp : view.cps) {
		view.cp_byte_offsets.push_back(view.text.size());
		AppendUtf8CodePoint(view.text, cp);
	}
	view.cp_byte_offsets.push_back(view.text.size());
}

MappedView BuildInitialMappedView(const std::string &clean_utf8) {
	MappedView view;
	view.text = clean_utf8;
	view.cps.reserve(clean_utf8.size());
	view.orig_starts.reserve(clean_utf8.size());
	view.orig_ends.reserve(clean_utf8.size());
	view.cp_byte_offsets.reserve(clean_utf8.size() + 1U);

	size_t i = 0;
	while (i < clean_utf8.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(clean_utf8, i, cp, seq_len)) {
			cp = 0xFFFDU;
			seq_len = 1U;
		}
		view.cp_byte_offsets.push_back(i);
		view.cps.push_back(cp);
		view.orig_starts.push_back(i);
		view.orig_ends.push_back(i + seq_len);
		i += seq_len;
	}
	view.cp_byte_offsets.push_back(clean_utf8.size());
	return view;
}

bool DecodeOneMappedPass(const MappedView &view, MappedView &out_view) {
	const auto &cps = view.cps;
	const auto &in_starts = view.orig_starts;
	const auto &in_ends = view.orig_ends;
	const size_t len = cps.size();

	out_view.cps.clear();
	out_view.orig_starts.clear();
	out_view.orig_ends.clear();
	out_view.cps.reserve(len);
	out_view.orig_starts.reserve(len);
	out_view.orig_ends.reserve(len);

	bool changed = false;
	size_t i = 0;
	while (i < len) {
		const uint32_t ch = cps[i];

		// 1. Double-escaped backslash before escape target
		if (ch == '\\' && i + 2U < len && cps[i + 1U] == '\\') {
			const uint32_t n2 = cps[i + 2U];
			size_t dummy_close = 0;
			uint32_t dummy_cp = 0;
			const bool is_double_target =
			    IsDoubleTargetSingle(n2) || ((n2 == 'x' || n2 == 'X') && NHexAt(cps, i + 3U, 2U)) ||
			    (n2 == 'U' && NHexAt(cps, i + 3U, 8U)) ||
			    ((n2 == 'u' || n2 == 'U') &&
			     (NHexAt(cps, i + 3U, 4U) || ParseBracedUnicode(cps, i + 3U, dummy_close, dummy_cp)));
			if (is_double_target) {
				out_view.cps.push_back('\\');
				out_view.orig_starts.push_back(in_starts[i]);
				out_view.orig_ends.push_back(in_ends[i + 1U]);
				changed = true;
				i += 2U;
				continue;
			}
		}

		// 2. Braced Unicode escape \u{000...HEX}
		if (ch == '\\' && i + 1U < len && (cps[i + 1U] == 'u' || cps[i + 1U] == 'U')) {
			size_t close_brace = 0;
			uint32_t cp = 0;
			if (ParseBracedUnicode(cps, i + 2U, close_brace, cp)) {
				const uint32_t emitted = (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) ? 0xFFFDU : cp;
				out_view.cps.push_back(emitted);
				out_view.orig_starts.push_back(in_starts[i]);
				out_view.orig_ends.push_back(in_ends[close_brace]);
				changed = true;
				i = close_brace + 1U;
				continue;
			}
		}

		// 2.5. 8-hex Unicode escape \UXXXXXXXX (must precede 4-hex \uXXXX)
		if (ch == '\\' && i + 1U < len && cps[i + 1U] == 'U' && NHexAt(cps, i + 2U, 8U)) {
			const uint32_t cp = ParseHexSlice(cps, i + 2U, 8U);
			const uint32_t emitted = (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) ? 0xFFFDU : cp;
			out_view.cps.push_back(emitted);
			out_view.orig_starts.push_back(in_starts[i]);
			out_view.orig_ends.push_back(in_ends[i + 9U]);
			changed = true;
			i += 10U;
			continue;
		}

		// 3. 4-hex Unicode escape \uXXXX (with UTF-16 surrogate pair combining)
		if (ch == '\\' && i + 1U < len && (cps[i + 1U] == 'u' || cps[i + 1U] == 'U') && NHexAt(cps, i + 2U, 4U)) {
			const uint32_t code_unit = ParseHexSlice(cps, i + 2U, 4U);
			if (code_unit >= 0xD800U && code_unit <= 0xDBFFU && i + 11U < len && cps[i + 6U] == '\\' &&
			    (cps[i + 7U] == 'u' || cps[i + 7U] == 'U') && NHexAt(cps, i + 8U, 4U)) {
				const uint32_t low_unit = ParseHexSlice(cps, i + 8U, 4U);
				if (low_unit >= 0xDC00U && low_unit <= 0xDFFFU) {
					const uint32_t combined = 0x10000U + ((code_unit - 0xD800U) << 10U) + (low_unit - 0xDC00U);
					out_view.cps.push_back(combined);
					out_view.orig_starts.push_back(in_starts[i]);
					out_view.orig_ends.push_back(in_ends[i + 11U]);
					changed = true;
					i += 12U;
					continue;
				}
			}
			const uint32_t emitted = (code_unit >= 0xD800U && code_unit <= 0xDFFFU) ? 0xFFFDU : code_unit;
			out_view.cps.push_back(emitted);
			out_view.orig_starts.push_back(in_starts[i]);
			out_view.orig_ends.push_back(in_ends[i + 5U]);
			changed = true;
			i += 6U;
			continue;
		}

		// 4. 2-hex escape \xXX
		if (ch == '\\' && i + 1U < len && (cps[i + 1U] == 'x' || cps[i + 1U] == 'X') && NHexAt(cps, i + 2U, 2U)) {
			const uint32_t cp = ParseHexSlice(cps, i + 2U, 2U);
			out_view.cps.push_back(cp);
			out_view.orig_starts.push_back(in_starts[i]);
			out_view.orig_ends.push_back(in_ends[i + 3U]);
			changed = true;
			i += 4U;
			continue;
		}

		// 5. Escaped slash \/, escaped quotes \" and \', and single-char control escapes
		if (ch == '\\' && i + 1U < len) {
			const uint32_t nxt = cps[i + 1U];
			if (nxt == '/' || nxt == '"' || nxt == '\'') {
				out_view.cps.push_back(nxt);
				out_view.orig_starts.push_back(in_starts[i]);
				out_view.orig_ends.push_back(in_ends[i + 1U]);
				changed = true;
				i += 2U;
				continue;
			}
			uint32_t ctrl_cp = 0;
			if (DecodeJsonControlEscape(nxt, ctrl_cp)) {
				out_view.cps.push_back(ctrl_cp);
				out_view.orig_starts.push_back(in_starts[i]);
				out_view.orig_ends.push_back(in_ends[i + 1U]);
				changed = true;
				i += 2U;
				continue;
			}
		}

		// 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
		if (ch == '%' && ValidPercentAt(cps, i)) {
			const uint32_t byte_val =
			    (static_cast<uint32_t>(HexValue(cps[i + 1U])) << 4U) | static_cast<uint32_t>(HexValue(cps[i + 2U]));
			if (byte_val < 0x80U) {
				out_view.cps.push_back(byte_val);
				out_view.orig_starts.push_back(in_starts[i]);
				out_view.orig_ends.push_back(in_ends[i + 2U]);
				changed = true;
				i += 3U;
			} else {
				const size_t run_start = i;
				std::string raw_bytes;
				while (i < len && ValidPercentAt(cps, i)) {
					const uint32_t b = (static_cast<uint32_t>(HexValue(cps[i + 1U])) << 4U) |
					                   static_cast<uint32_t>(HexValue(cps[i + 2U]));
					if (b < 0x80U) {
						break;
					}
					raw_bytes.push_back(static_cast<char>(b));
					i += 3U;
				}
				const size_t span_s = in_starts[run_start];
				const size_t span_e = in_ends[i - 1U];
				size_t rb_pos = 0;
				while (rb_pos < raw_bytes.size()) {
					uint32_t dec_cp = 0;
					size_t dec_len = 0;
					if (DecodeUtf8CodePoint(raw_bytes, rb_pos, dec_cp, dec_len)) {
						out_view.cps.push_back(dec_cp);
						rb_pos += dec_len;
					} else {
						out_view.cps.push_back(0xFFFDU);
						++rb_pos;
					}
					out_view.orig_starts.push_back(span_s);
					out_view.orig_ends.push_back(span_e);
				}
				changed = true;
			}
			continue;
		}

		out_view.cps.push_back(ch);
		out_view.orig_starts.push_back(in_starts[i]);
		out_view.orig_ends.push_back(in_ends[i]);
		++i;
	}

	FinalizeMappedViewText(out_view);
	return changed;
}

void BuildMappedViews(const std::string &clean_utf8, std::vector<MappedView> &out_views, bool &out_exceeded_depth) {
	out_views.clear();
	out_exceeded_depth = false;
	out_views.push_back(BuildInitialMappedView(clean_utf8));
	if (clean_utf8.find('\\') == std::string::npos && clean_utf8.find('%') == std::string::npos) {
		return;
	}

	for (size_t pass = 0; pass < kMaxDecodePasses; ++pass) {
		const MappedView &current = out_views.back();
		if (!HasDecodableEscape(current.cps)) {
			return;
		}
		MappedView next;
		const bool changed = DecodeOneMappedPass(current, next);
		if (!changed || next.text == current.text) {
			return;
		}
		out_views.push_back(std::move(next));
	}

	const MappedView &last = out_views.back();
	if (HasDecodableEscape(last.cps)) {
		MappedView probe;
		const bool probe_changed = DecodeOneMappedPass(last, probe);
		if (probe_changed && probe.text != last.text) {
			out_exceeded_depth = true;
		}
	}
}

bool StartsWithAsciiCi(const std::vector<uint32_t> &cps, size_t offset, std::string_view lower_target) {
	if (offset + lower_target.size() > cps.size()) {
		return false;
	}
	for (size_t k = 0; k < lower_target.size(); ++k) {
		uint32_t c = cps[offset + k];
		if (c >= 'A' && c <= 'Z') {
			c += 0x20U;
		}
		if (c != static_cast<uint8_t>(lower_target[k])) {
			return false;
		}
	}
	return true;
}

bool StartsWithRedacted(const std::vector<uint32_t> &cps, size_t pos) {
	if (pos + kRedactedPlaceholder.size() > cps.size()) {
		return false;
	}
	for (size_t k = 0; k < kRedactedPlaceholder.size(); ++k) {
		if (cps[pos + k] != static_cast<uint8_t>(kRedactedPlaceholder[k])) {
			return false;
		}
	}
	return true;
}

bool IsRedactedPlaceholderRange(const std::vector<uint32_t> &cps, size_t start, size_t end) {
	const size_t n = end - start;
	if (n == kRedactedPlaceholder.size()) {
		return StartsWithRedacted(cps, start);
	}
	if (n == kRedactedPlaceholder.size() + 1U) {
		return StartsWithRedacted(cps, start) && cps[start + kRedactedPlaceholder.size()] == '.';
	}
	return false;
}

bool IsChallengeParamName(const std::vector<uint32_t> &cps, size_t start, size_t end) {
	const size_t n = end - start;
	if (n == 0U || n > kMaxChallengeParamLen) {
		return false;
	}
	char buf[kMaxChallengeParamLen];
	for (size_t k = 0; k < n; ++k) {
		const uint32_t c = cps[start + k];
		if (c > 0x7FU) {
			return false;
		}
		buf[k] = AsciiToLower(static_cast<char>(c));
	}
	const std::string_view name(buf, n);
	// Strictly sorted RFC 9110 auth challenge parameter names.
	static constexpr std::array<std::string_view, 13> kParams = {{
	    "algorithm",
	    "charset",
	    "domain",
	    "error",
	    "error_description",
	    "error_uri",
	    "nonce",
	    "opaque",
	    "qop",
	    "realm",
	    "scope",
	    "stale",
	    "title",
	}};
	return std::binary_search(kParams.begin(), kParams.end(), name);
}

bool IsAuthProseWord(const std::vector<uint32_t> &cps, size_t start, size_t end) {
	const size_t n = end - start;
	if (n == 0U || n > kMaxStopwordLen) {
		return false;
	}
	char lower[kMaxStopwordLen];
	bool all_lower = true;
	bool all_upper = true;
	bool title_case = true;
	for (size_t k = 0; k < n; ++k) {
		const uint32_t c = cps[start + k];
		if (IsAsciiLower(c)) {
			all_upper = false;
			if (k == 0U) {
				title_case = false;
			}
			lower[k] = static_cast<char>(c);
		} else if (IsAsciiUpper(c)) {
			all_lower = false;
			if (k > 0U) {
				title_case = false;
			}
			lower[k] = static_cast<char>(c + 0x20U);
		} else {
			return false;
		}
	}
	if (!all_lower && !all_upper && !title_case) {
		return false;
	}
	const std::string_view word(lower, n);
	// Strictly sorted English auth/error prose stopwords.
	static constexpr std::array<std::string_view, 45> kStopwords = {{
	    "access",
	    "auth",
	    "authentication",
	    "authorization",
	    "basic",
	    "bearer",
	    "credential",
	    "credentials",
	    "digest",
	    "endpoint",
	    "error",
	    "exchange",
	    "expired",
	    "failed",
	    "format",
	    "grant",
	    "header",
	    "headers",
	    "invalid",
	    "issued",
	    "length",
	    "limit",
	    "mismatch",
	    "missing",
	    "mode",
	    "payload",
	    "paymos",
	    "refreshed",
	    "request",
	    "required",
	    "revoked",
	    "rotated",
	    "scheme",
	    "scope",
	    "secret",
	    "setup",
	    "signature",
	    "signing",
	    "token",
	    "tokens",
	    "type",
	    "validation",
	    "value",
	    "verification",
	    "webhook",
	}};
	return std::binary_search(kStopwords.begin(), kStopwords.end(), word);
}

bool LooksLikeBearerToken(const std::vector<uint32_t> &cps, size_t start, size_t end) {
	const size_t n = end - start;
	if (n < 4U || IsRedactedPlaceholderRange(cps, start, end) || IsAuthProseWord(cps, start, end)) {
		return false;
	}
	if (n >= 6U) {
		return true;
	}
	for (size_t k = start; k < end; ++k) {
		if (!IsAsciiLower(cps[k])) {
			return true;
		}
	}
	return false;
}

bool LooksLikeBasicToken(const std::vector<uint32_t> &cps, size_t start, size_t end) {
	const size_t n = end - start;
	if (n < 4U || IsRedactedPlaceholderRange(cps, start, end) || IsAuthProseWord(cps, start, end)) {
		return false;
	}
	bool has_upper = false;
	bool has_lower = false;
	bool has_special = false;
	for (size_t k = start; k < end; ++k) {
		const uint32_t c = cps[k];
		if (IsAsciiUpper(c)) {
			has_upper = true;
		} else if (IsAsciiLower(c)) {
			has_lower = true;
		} else if (IsAsciiDigit(c) || c == '+' || c == '/' || c == '=' || c == ':' || c == '-' || c == '_') {
			has_special = true;
		} else {
			return false;
		}
	}
	if (n >= 8U) {
		return true;
	}
	return (has_upper && has_lower) || has_special;
}

enum class AuthSchemeKind : uint8_t { None, Hmac, Bearer, Basic, Token };

bool MatchAuthSchemeAt(const std::vector<uint32_t> &cps, size_t offset, AuthSchemeKind &out_kind, size_t &out_len) {
	if (StartsWithAsciiCi(cps, offset, "hmac-sha256")) {
		out_kind = AuthSchemeKind::Hmac;
		out_len = 11U;
		return true;
	}
	if (StartsWithAsciiCi(cps, offset, "bearer")) {
		out_kind = AuthSchemeKind::Bearer;
		out_len = 6U;
		return true;
	}
	if (StartsWithAsciiCi(cps, offset, "basic")) {
		out_kind = AuthSchemeKind::Basic;
		out_len = 5U;
		return true;
	}
	if (StartsWithAsciiCi(cps, offset, "token")) {
		out_kind = AuthSchemeKind::Token;
		out_len = 5U;
		return true;
	}
	return false;
}

bool IsAdjacentAuthScheme(const std::vector<uint32_t> &cps, size_t pos) {
	AuthSchemeKind kind = AuthSchemeKind::None;
	size_t scheme_len = 0;
	if (!MatchAuthSchemeAt(cps, pos, kind, scheme_len)) {
		return false;
	}
	const size_t after = pos + scheme_len;
	if (after >= cps.size()) {
		return true;
	}
	const uint32_t ch = cps[after];
	return IsAuthSeparator(ch) || ch == ':' || !IsAuthTokenChar(ch);
}

inline bool IsChallengeStructuralClose(uint32_t cp) {
	return cp == ',' || cp == '}' || cp == ']' || cp == '>' || cp == ';' || cp == ')';
}

//! Incremental O(1)-amortized-per-codepoint quote-nesting parity tracker along the current line
//! (reset at '\r'/'\n') for (quote_kind, raw_len_bucket) levels:
//!   bucket 0: raw_len == 1 (unescaped '"' / '\'')
//!   bucket 1: raw_len == 2 (JSON-escaped '\"' / '\'')
//!   bucket 2: raw_len >= 3 (deeper-escaped quotes, %22, \u0022, etc.)
//! Skips English contractions (e.g. "can't") for unescaped single quotes.
struct QuoteParityTracker {
	uint8_t parity[2][3] = {{0, 0, 0}, {0, 0, 0}};
	size_t cursor = 0;

	static size_t KindIndex(uint32_t q) { return (q == '"') ? 0U : 1U; }
	static size_t BucketIndex(size_t raw_len) { return (raw_len <= 1U) ? 0U : ((raw_len == 2U) ? 1U : 2U); }

	void ResetLine() {
		for (size_t k = 0; k < 2U; ++k) {
			for (size_t b = 0; b < 3U; ++b) {
				parity[k][b] = 0U;
			}
		}
	}

	bool IsOdd(uint32_t q, size_t raw_len) const {
		if (q != '"' && q != '\'') {
			return false;
		}
		return parity[KindIndex(q)][BucketIndex(raw_len)] != 0U;
	}

	void AdvanceTo(const MappedView &view, size_t target) {
		const auto &cps = view.cps;
		const auto &os = view.orig_starts;
		const auto &oe = view.orig_ends;
		const size_t len = cps.size();
		const size_t limit = MinSize(target, len);

		while (cursor < limit) {
			const uint32_t ch = cps[cursor];
			if (ch == '\r' || ch == '\n') {
				ResetLine();
				++cursor;
				continue;
			}
			if (ch == '\\') {
				size_t bs = 0;
				while (cursor + bs < limit && cps[cursor + bs] == '\\') {
					++bs;
				}
				if (cursor + bs < limit && (cps[cursor + bs] == '"' || cps[cursor + bs] == '\'')) {
					const size_t q_idx = cursor + bs;
					const uint32_t q = cps[q_idx];
					// Odd backslash runs escape the quote; even runs are literal backslashes before an unescaped quote.
					const size_t raw_len = ((bs % 2U) == 1U) ? (oe[q_idx] - os[cursor]) : (oe[q_idx] - os[q_idx]);
					parity[KindIndex(q)][BucketIndex(raw_len)] ^= 1U;
					cursor = q_idx + 1U;
					continue;
				}
				cursor += bs;
				continue;
			}
			if (ch == '"' || ch == '\'') {
				const size_t raw_len = oe[cursor] - os[cursor];
				const bool is_contraction = (ch == '\'') && (raw_len == 1U) && (cursor > 0U) && (cursor + 1U < len) &&
				                            IsAsciiAlpha(cps[cursor - 1U]) && IsAsciiAlpha(cps[cursor + 1U]);
				if (!is_contraction) {
					parity[KindIndex(ch)][BucketIndex(raw_len)] ^= 1U;
				}
			}
			++cursor;
		}
	}
};

//! Verify that a challenge parameter (e.g. `realm=`) is followed by a genuine opening quote
//! (`"`, `'`, `\"`, `\'`, etc.) with a bounded matching closing quote at the same escaping level,
//! is NOT closing an already-open outer quote at that level (tracked via line-scoped parity),
//! and does NOT match a structural close, empty/whitespace-only span, or next attribute (`...=`).
//! Strictly O(1) bounded work.
bool HasMatchingChallengeQuote(const MappedView &view, const QuoteParityTracker &parity, size_t tok_end,
                               size_t &out_after_open_quote) {
	const auto &cps = view.cps;
	const auto &os = view.orig_starts;
	const auto &oe = view.orig_ends;
	const size_t len = cps.size();
	if (tok_end >= len) {
		return false;
	}

	// Case 1: direct quote char at tok_end (raw '"'/'\'' or decoded quote from escaped pass).
	if (cps[tok_end] == '"' || cps[tok_end] == '\'') {
		const uint32_t q = cps[tok_end];
		const size_t inner_raw_len = oe[tok_end] - os[tok_end];
		if (parity.IsOdd(q, inner_raw_len)) {
			return false;
		}
		const size_t val_start = tok_end + 1U;
		if (val_start >= len || IsChallengeStructuralClose(cps[val_start])) {
			return false;
		}
		const size_t scan_limit = MinSize(len, val_start + kMaxChallengeParamValueLen);
		size_t p = val_start;
		bool has_non_ws = false;
		uint32_t first_non_ws = 0;
		uint32_t last_non_ws = 0;
		while (p < scan_limit) {
			const uint32_t c = cps[p];
			if (c == '\r' || c == '\n' || c == '\0') {
				return false;
			}
			if (c == '\\') {
				if (p + 1U >= scan_limit) {
					return false;
				}
				const uint32_t esc_ch = cps[p + 1U];
				if (esc_ch == '\r' || esc_ch == '\n' || esc_ch == '\0') {
					return false;
				}
				has_non_ws = true;
				if (first_non_ws == 0U) {
					first_non_ws = '\\';
				}
				last_non_ws = IsAsciiSpace(esc_ch) ? static_cast<uint32_t>('\\') : esc_ch;
				p += 2U;
				continue;
			}
			if (c == q) {
				if ((oe[p] - os[p]) == inner_raw_len) {
					if (!has_non_ws || IsChallengeStructuralClose(first_non_ws) || last_non_ws == '=') {
						return false;
					}
					out_after_open_quote = val_start;
					return true;
				}
				return false;
			}
			if (!IsAsciiSpace(c)) {
				has_non_ws = true;
				if (first_non_ws == 0U) {
					first_non_ws = c;
				}
				last_non_ws = c;
			}
			++p;
		}
		return false;
	}

	// Case 2: backslash-escaped quote at tok_end (e.g. \"Paymos\" or \'Paymos\' in raw JSON logs).
	if (cps[tok_end] == '\\') {
		size_t bs = 0;
		while (tok_end + bs < len && cps[tok_end + bs] == '\\') {
			++bs;
		}
		if ((bs % 2U) == 0U || tok_end + bs >= len) {
			return false;
		}
		const size_t q_idx = tok_end + bs;
		const uint32_t q = cps[q_idx];
		if (q != '"' && q != '\'') {
			return false;
		}
		const size_t inner_raw_len = oe[q_idx] - os[tok_end];
		if (parity.IsOdd(q, inner_raw_len)) {
			return false;
		}
		const size_t val_start = q_idx + 1U;
		if (val_start >= len || IsChallengeStructuralClose(cps[val_start])) {
			return false;
		}
		const size_t scan_limit = MinSize(len, val_start + kMaxChallengeParamValueLen);
		size_t p = val_start;
		bool has_non_ws = false;
		uint32_t first_non_ws = 0;
		uint32_t last_non_ws = 0;
		while (p < scan_limit) {
			const uint32_t c = cps[p];
			if (c == '\r' || c == '\n' || c == '\0' || c == q) {
				return false;
			}
			if (c == '\\') {
				size_t c_bs = 0;
				while (p + c_bs < len && cps[p + c_bs] == '\\') {
					++c_bs;
				}
				if (p + c_bs < len && cps[p + c_bs] == q) {
					if ((c_bs % 2U) == 0U) {
						return false;
					}
					const size_t cand_raw_len = oe[p + c_bs] - os[p];
					if (c_bs == bs && cand_raw_len == inner_raw_len) {
						if (!has_non_ws || IsChallengeStructuralClose(first_non_ws) || last_non_ws == '=') {
							return false;
						}
						out_after_open_quote = val_start;
						return true;
					}
					if (c_bs < bs) {
						return false;
					}
					has_non_ws = true;
					if (first_non_ws == 0U) {
						first_non_ws = '\\';
					}
					last_non_ws = q;
					p += c_bs + 1U;
					continue;
				}
				has_non_ws = true;
				if (first_non_ws == 0U) {
					first_non_ws = '\\';
				}
				if ((c_bs % 2U) == 1U && p + c_bs < len) {
					const uint32_t esc_ch = cps[p + c_bs];
					if (esc_ch == '\r' || esc_ch == '\n' || esc_ch == '\0') {
						return false;
					}
					last_non_ws = IsAsciiSpace(esc_ch) ? static_cast<uint32_t>('\\') : esc_ch;
					p += c_bs + 1U;
				} else {
					last_non_ws = '\\';
					p += c_bs;
				}
				continue;
			}
			if (!IsAsciiSpace(c)) {
				has_non_ws = true;
				if (first_non_ws == 0U) {
					first_non_ws = c;
				}
				last_non_ws = c;
			}
			++p;
		}
		return false;
	}

	return false;
}

void CollectAuthSchemeSpans(const MappedView &view, std::vector<ByteSpan> &out_spans) {
	const auto &cps = view.cps;
	const auto &os = view.orig_starts;
	const auto &oe = view.orig_ends;
	const size_t len = cps.size();
	size_t i = 0;

	QuoteParityTracker quote_parity;

	// Watermark cache over maximal contiguous unquoted token runs guarantees strict O(N)
	// even on adversarial inputs like ("Basic+foo+" * N) + "!" or ("Basic+foo!+" * N) + "=\"".
	bool has_cached_run = false;
	size_t cached_run_start = 0;
	size_t cached_run_end = 0;
	size_t cached_core_end = 0;
	bool cached_basic_scanned = false;
	bool cached_basic_has_bad = false;
	size_t cached_basic_last_bad = 0;
	size_t cached_basic_checked_from = 0;

	while (i < len) {
		if (i > 0U && (IsAsciiAlnum(cps[i - 1U]) || cps[i - 1U] == '_')) {
			++i;
			continue;
		}
		AuthSchemeKind scheme = AuthSchemeKind::None;
		size_t scheme_len = 0;
		if (!MatchAuthSchemeAt(cps, i, scheme, scheme_len)) {
			++i;
			continue;
		}

		const size_t ws_start = i + scheme_len;
		size_t ws_end = ws_start;
		while (ws_end < len && IsAuthSeparator(cps[ws_end])) {
			++ws_end;
		}
		if (ws_end < len && cps[ws_end] == ':') {
			++ws_end;
			while (ws_end < len && IsAuthSeparator(cps[ws_end])) {
				++ws_end;
			}
		}

		if (ws_end == ws_start || ws_end >= len) {
			i = (ws_end > i + 1U) ? ws_end : (i + 1U);
			continue;
		}

		uint32_t quote_char = 0;
		size_t tok_start = ws_end;
		if (cps[tok_start] == '"' || cps[tok_start] == '\'') {
			quote_char = cps[tok_start];
			++tok_start;
			if (tok_start >= len) {
				i = ws_end + 1U;
				continue;
			}
		}

		// Never consume an adjacent auth-scheme keyword as the credential payload.
		if (IsAdjacentAuthScheme(cps, tok_start)) {
			i = tok_start;
			continue;
		}

		size_t tok_end = tok_start;
		size_t core_end = tok_start;
		if (quote_char == 0U && has_cached_run && cached_run_start <= tok_start && tok_start < cached_run_end) {
			tok_end = cached_run_end;
			core_end = cached_core_end;
		} else {
			while (tok_end < len) {
				if (quote_char != 0U && cps[tok_end] == quote_char) {
					break;
				}
				if (StartsWithRedacted(cps, tok_end)) {
					tok_end += kRedactedPlaceholder.size();
				} else if (IsAuthTokenChar(cps[tok_end])) {
					++tok_end;
				} else if (cps[tok_end] == '\\' && tok_end + 1U < len && cps[tok_end + 1U] == '/') {
					tok_end += 2U;
				} else {
					break;
				}
			}

			core_end = tok_end;
			const bool trailing_dot_boundary =
			    (quote_char != 0U) || (tok_end == len) || !IsAuthTokenChar(cps[tok_end]);
			if (trailing_dot_boundary) {
				while (core_end > tok_start && cps[core_end - 1U] == '.') {
					--core_end;
				}
			}
			if (quote_char == 0U) {
				has_cached_run = true;
				cached_run_start = tok_start;
				cached_run_end = tok_end;
				cached_core_end = core_end;
				cached_basic_scanned = false;
				cached_basic_has_bad = false;
				cached_basic_last_bad = 0;
				cached_basic_checked_from = core_end;
			}
		}

		if (core_end > tok_start) {
			// O(1) RFC 9110 auth challenge param preservation (e.g. Basic realm="Paymos",
			// {"h":"Basic realm=\"Paymos\""}) while redacting JSON-closing-quote credentials
			// like {"Authorization":"Basic charset="} and {"Authorization":"Basic dXNlcg=="}.
			size_t after_open_quote = tok_end;
			bool is_challenge_param = false;
			if (quote_char == 0U && core_end > tok_start + 1U && (core_end - 1U - tok_start) <= kMaxChallengeParamLen &&
			    cps[core_end - 1U] == '=' && tok_end < len &&
			    (cps[tok_end] == '"' || cps[tok_end] == '\'' || cps[tok_end] == '\\') &&
			    IsChallengeParamName(cps, tok_start, core_end - 1U)) {
				quote_parity.AdvanceTo(view, i);
				is_challenge_param = HasMatchingChallengeQuote(view, quote_parity, tok_end, after_open_quote);
			}

			if (is_challenge_param) {
				i = after_open_quote;
				continue;
			}

			bool should_redact = false;
			if (scheme == AuthSchemeKind::Basic) {
				if (quote_char == 0U) {
					if (!cached_basic_scanned) {
						cached_basic_scanned = true;
						cached_basic_has_bad = false;
						size_t idx = core_end;
						while (idx > tok_start) {
							--idx;
							if (!IsBasicTokenChar(cps[idx])) {
								cached_basic_has_bad = true;
								cached_basic_last_bad = idx;
								break;
							}
						}
						cached_basic_checked_from = cached_basic_has_bad ? cached_basic_last_bad : tok_start;
					} else if (!cached_basic_has_bad && tok_start < cached_basic_checked_from) {
						size_t idx = cached_basic_checked_from;
						while (idx > tok_start) {
							--idx;
							if (!IsBasicTokenChar(cps[idx])) {
								cached_basic_has_bad = true;
								cached_basic_last_bad = idx;
								break;
							}
						}
						cached_basic_checked_from = tok_start;
					}

					if (cached_basic_has_bad && cached_basic_last_bad >= tok_start) {
						i = (ws_end > i + 1U) ? ws_end : (i + 1U);
						continue;
					}
				}
				should_redact = LooksLikeBasicToken(cps, tok_start, core_end);
			} else if (scheme == AuthSchemeKind::Hmac) {
				if (!IsRedactedPlaceholderRange(cps, tok_start, core_end) &&
				    !IsAuthProseWord(cps, tok_start, core_end)) {
					bool has_colon = false;
					for (size_t k = tok_start; k < core_end; ++k) {
						if (cps[k] == ':') {
							has_colon = true;
							break;
						}
					}
					should_redact = has_colon || (core_end - tok_start) >= 6U;
				}
			} else {
				// Bearer and Token
				should_redact = LooksLikeBearerToken(cps, tok_start, core_end);
			}

			if (should_redact) {
				out_spans.push_back({os[tok_start], oe[core_end - 1U]});
				i = (quote_char != 0U && tok_end < len && cps[tok_end] == quote_char) ? (tok_end + 1U) : tok_end;
				continue;
			}
		}

		// On rejected runs (including rejected quoted runs), NEVER jump past tok_end (no quote-blinding).
		i = (ws_end > i + 1U) ? ws_end : (i + 1U);
	}
}

void CollectV1HexSpans(const MappedView &view, std::vector<ByteSpan> &out_spans) {
	const auto &cps = view.cps;
	const auto &os = view.orig_starts;
	const auto &oe = view.orig_ends;
	const size_t len = cps.size();
	if (len < 19U) {
		return;
	}

	size_t i = 0;
	while (i + 3U <= len) {
		const uint32_t c0 = cps[i];
		if ((c0 != 'v' && c0 != 'V') || cps[i + 1U] != '1') {
			++i;
			continue;
		}
		// '_' is NOT alnum, so webhook_v1=<64-hex> IS matched.
		if (i > 0U && IsAsciiAlnum(cps[i - 1U])) {
			i += 2U;
			continue;
		}

		size_t p = i + 2U;
		if (i > 0U && (cps[i - 1U] == '"' || cps[i - 1U] == '\'') && p < len && cps[p] == cps[i - 1U]) {
			++p;
		}
		while (p < len && IsV1Whitespace(cps[p])) {
			++p;
		}
		if (p >= len || (cps[p] != '=' && cps[p] != ':')) {
			i += 2U;
			continue;
		}
		++p;
		while (p < len && IsV1Whitespace(cps[p])) {
			++p;
		}

		uint32_t quote_char = 0;
		if (p < len && (cps[p] == '"' || cps[p] == '\'')) {
			quote_char = cps[p];
			++p;
		}

		const size_t hex_start = p;
		while (p < len && IsHexCode(cps[p])) {
			++p;
		}
		const size_t hex_len = p - hex_start;
		const bool right_ok = (p == len) || (quote_char != 0U && cps[p] == quote_char) || !IsAsciiAlnum(cps[p]);

		if (hex_len >= 64U || (hex_len >= 16U && right_ok)) {
			out_spans.push_back({os[hex_start], oe[p - 1U]});
			i = (quote_char != 0U && p < len && cps[p] == quote_char) ? (p + 1U) : p;
		} else {
			i = (p > i + 2U) ? p : (i + 2U);
		}
	}
}

size_t MatchCredentialPrefixAt(const std::vector<uint32_t> &cps, size_t offset) {
	static constexpr std::array<std::string_view, 10> kPrefixes = {{
	    "pk_live_",
	    "pk_test_",
	    "rk_live_",
	    "rk_test_",
	    "sk_live_",
	    "sk_test_",
	    "rs_live_",
	    "rs_test_",
	    "whsec_",
	    "wgt_",
	}};
	for (std::string_view prefix : kPrefixes) {
		if (StartsWithAsciiCi(cps, offset, prefix)) {
			return prefix.size();
		}
	}
	return 0U;
}

void CollectCredentialPrefixSpans(const MappedView &view, std::vector<ByteSpan> &out_spans) {
	const auto &cps = view.cps;
	const auto &os = view.orig_starts;
	const auto &oe = view.orig_ends;
	const size_t len = cps.size();
	if (len < 5U) {
		return;
	}

	size_t i = 0;
	while (i < len) {
		// '_' is NOT alnum, so _sk_test_... and my_whsec_... ARE caught.
		if (i > 0U && IsAsciiAlnum(cps[i - 1U])) {
			++i;
			continue;
		}
		const size_t prefix_len = MatchCredentialPrefixAt(cps, i);
		if (prefix_len == 0U) {
			++i;
			continue;
		}

		const size_t body_start = i + prefix_len;
		size_t body_end = body_start;
		while (body_end < len) {
			const uint32_t ch = cps[body_end];
			if (ch == '%') {
				if (ValidPercentAt(cps, body_end)) {
					const uint32_t byte_val = (static_cast<uint32_t>(HexValue(cps[body_end + 1U])) << 4U) |
					                          static_cast<uint32_t>(HexValue(cps[body_end + 2U]));
					if (byte_val <= 0x20U || byte_val == 0x7FU ||
					    (byte_val < 0x80U && IsCredentialDelimiter(byte_val))) {
						break;
					}
				}
				++body_end;
			} else if (IsCredentialBodyChar(ch)) {
				++body_end;
			} else if (ch == '\\' && body_end + 1U < len && cps[body_end + 1U] == '/') {
				body_end += 2U;
			} else {
				break;
			}
		}

		size_t core_end = body_end;
		if (core_end > body_start && cps[core_end - 1U] == '.' && (core_end == len || IsAsciiSpace(cps[core_end]))) {
			--core_end;
		}

		// Preserve masked placeholders like "pk_test_****" or "pk_live_*".
		size_t stars_start = core_end;
		while (stars_start > body_start && cps[stars_start - 1U] == '*') {
			--stars_start;
		}
		if (stars_start == body_start) {
			i = (body_end > body_start) ? body_end : body_start;
			continue;
		}

		out_spans.push_back({os[i], oe[core_end - 1U]});
		i = body_end;
	}
}

std::string Rfc3986EncodeAllBytes(std::string_view input) {
	static constexpr char kUpperHex[] = "0123456789ABCDEF";
	std::string out;
	out.reserve(input.size() * 3U);
	for (char c : input) {
		const uint8_t b = static_cast<uint8_t>(c);
		out.push_back('%');
		out.push_back(kUpperHex[(b >> 4U) & 0x0FU]);
		out.push_back(kUpperHex[b & 0x0FU]);
	}
	return out;
}

std::string ToLowerAsciiString(std::string_view s) {
	std::string out(s);
	for (char &c : out) {
		c = AsciiToLower(c);
	}
	return out;
}

std::string ReplaceSlashWithEscaped(std::string_view s) {
	std::string out;
	out.reserve(s.size() + 4U);
	for (char c : s) {
		if (c == '/') {
			out.append("\\/");
		} else {
			out.push_back(c);
		}
	}
	return out;
}

std::vector<std::string> ExpandExplicitSecrets(const std::vector<std::string_view> &secrets) {
	std::vector<std::string> variants;
	if (secrets.empty()) {
		return variants;
	}

	auto add_variant = [&](std::string candidate) {
		if (candidate.size() < kMinExplicitSecretLength) {
			return;
		}
		if (ContainsAsciiFold(kRedactedUpper, ToLowerAsciiString(candidate))) {
			return;
		}
		variants.push_back(std::move(candidate));
	};

	auto expand_one = [&](const std::string &base) {
		if (base.size() < kMinExplicitSecretLength) {
			return;
		}
		if (ContainsAsciiFold(kRedactedUpper, ToLowerAsciiString(base))) {
			return;
		}
		add_variant(base);
		const std::string escaped_json = EscapeJsonString(base);
		if (escaped_json.size() >= 2U) {
			const std::string inner = escaped_json.substr(1U, escaped_json.size() - 2U);
			add_variant(inner);
			if (inner.find('/') != std::string::npos) {
				add_variant(ReplaceSlashWithEscaped(inner));
			}
		}
		if (base.find('/') != std::string::npos) {
			add_variant(ReplaceSlashWithEscaped(base));
		}
		const std::string pct = Rfc3986Encode(base);
		add_variant(pct);
		add_variant(ToLowerAsciiString(pct));
		add_variant(Rfc3986Encode(pct));
		const std::string pct_all = Rfc3986EncodeAllBytes(base);
		add_variant(pct_all);
		add_variant(ToLowerAsciiString(pct_all));
	};

	for (std::string_view item : secrets) {
		if (item.empty()) {
			continue;
		}
		const std::string clean = SafeUtf8(item);
		expand_one(clean);
		const std::string_view trimmed = TrimAsciiSpaces(clean);
		if (trimmed.size() != clean.size() && !trimmed.empty()) {
			expand_one(std::string(trimmed));
		}
	}

	std::sort(variants.begin(), variants.end());
	variants.erase(std::unique(variants.begin(), variants.end()), variants.end());
	std::sort(variants.begin(), variants.end(),
	          [](const std::string &a, const std::string &b) { return a.size() > b.size(); });
	return variants;
}

void CollectExplicitSecretSpans(const MappedView &view, const std::vector<std::string> &expanded_secrets,
                                std::vector<ByteSpan> &out_spans) {
	if (expanded_secrets.empty() || view.text.empty()) {
		return;
	}
	const auto &offsets = view.cp_byte_offsets;
	const auto &os = view.orig_starts;
	const auto &oe = view.orig_ends;

	for (const std::string &variant : expanded_secrets) {
		const size_t v_len = variant.size();
		if (v_len == 0U || v_len > view.text.size()) {
			continue;
		}
		size_t pos = 0;
		while (pos + v_len <= view.text.size()) {
			const size_t idx = view.text.find(variant, pos);
			if (idx == std::string::npos) {
				break;
			}
			const auto it_start = std::lower_bound(offsets.begin(), offsets.end(), idx);
			const auto it_end = std::lower_bound(offsets.begin(), offsets.end(), idx + v_len);
			if (it_start != offsets.end() && it_end != offsets.begin()) {
				const size_t cp_start = static_cast<size_t>(it_start - offsets.begin());
				const size_t cp_end_excl = static_cast<size_t>(it_end - offsets.begin());
				if (cp_start < view.cps.size() && cp_end_excl > cp_start && cp_end_excl <= view.cps.size()) {
					out_spans.push_back({os[cp_start], oe[cp_end_excl - 1U]});
				}
			}
			pos = idx + v_len;
		}
	}
}

void CollectAllSpansAcrossViews(const std::vector<MappedView> &views, const std::vector<std::string> &expanded_secrets,
                                std::vector<ByteSpan> &out_spans) {
	for (const MappedView &view : views) {
		CollectExplicitSecretSpans(view, expanded_secrets, out_spans);
		CollectAuthSchemeSpans(view, out_spans);
		CollectV1HexSpans(view, out_spans);
		CollectCredentialPrefixSpans(view, out_spans);
	}
}

std::vector<ByteSpan> MergeSpans(std::vector<ByteSpan> spans, size_t byte_len) {
	std::vector<ByteSpan> valid;
	valid.reserve(spans.size());
	for (const ByteSpan &sp : spans) {
		if (sp.start < sp.end && sp.end <= byte_len) {
			valid.push_back(sp);
		}
	}
	if (valid.size() <= 1U) {
		return valid;
	}
	std::sort(valid.begin(), valid.end(), [](const ByteSpan &a, const ByteSpan &b) {
		if (a.start != b.start) {
			return a.start < b.start;
		}
		return a.end < b.end;
	});
	std::vector<ByteSpan> merged;
	merged.reserve(valid.size());
	merged.push_back(valid.front());
	for (size_t i = 1U; i < valid.size(); ++i) {
		if (valid[i].start <= merged.back().end) {
			if (valid[i].end > merged.back().end) {
				merged.back().end = valid[i].end;
			}
		} else {
			merged.push_back(valid[i]);
		}
	}
	return merged;
}

std::string ApplySpans(const std::string &clean_utf8, std::vector<ByteSpan> spans) {
	const std::vector<ByteSpan> merged = MergeSpans(std::move(spans), clean_utf8.size());
	if (merged.empty()) {
		return clean_utf8;
	}
	std::string out;
	out.reserve(clean_utf8.size());
	size_t cursor = 0;
	for (const ByteSpan &sp : merged) {
		if (sp.start > cursor) {
			out.append(clean_utf8.data() + cursor, sp.start - cursor);
		}
		out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
		cursor = sp.end;
	}
	if (cursor < clean_utf8.size()) {
		out.append(clean_utf8.data() + cursor, clean_utf8.size() - cursor);
	}
	return out;
}

bool ContainsAnchoredKeyPrefix(std::string_view text) {
	if (text.empty()) {
		return false;
	}
	static constexpr std::array<std::string_view, 6> kAnchoredPrefixes = {{
	    "pk_",
	    "rk_",
	    "sk_",
	    "rs_",
	    "whsec_",
	    "wgt_",
	}};
	const std::string clean = SafeUtf8(text);
	const MappedView view = BuildInitialMappedView(clean);
	for (size_t i = 0; i < view.cps.size(); ++i) {
		if (i > 0U && IsAsciiAlnum(view.cps[i - 1U])) {
			continue;
		}
		for (std::string_view prefix : kAnchoredPrefixes) {
			if (StartsWithAsciiCi(view.cps, i, prefix)) {
				return true;
			}
		}
	}
	return false;
}

bool ContainsAnchoredSecretPrefix(std::string_view text) {
	return ContainsAnchoredKeyPrefix(text);
}

// ---------------------------------------------------------------------------
// Strict Multi-Pass Percent Decoding & Path / Route Validators
// ---------------------------------------------------------------------------

bool HasMalformedPercent(std::string_view s) {
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] != '%') {
			continue;
		}
		if (s.size() - i < 3U || !IsHexCode(static_cast<uint8_t>(s[i + 1U])) ||
		    !IsHexCode(static_cast<uint8_t>(s[i + 2U]))) {
			return true;
		}
		i += 2U;
	}
	return false;
}

bool HasEncodedForbiddenPathByte(std::string_view s) {
	for (size_t i = 0; i + 2U < s.size(); ++i) {
		if (s[i] != '%') {
			continue;
		}
		uint8_t hi = 0;
		uint8_t lo = 0;
		if (DecodeHexDigit(s[i + 1U], hi) && DecodeHexDigit(s[i + 2U], lo)) {
			const uint8_t b = static_cast<uint8_t>((hi << 4U) | lo);
			if (b <= 0x1FU || b == 0x7FU || b == '.' || b == '/' || b == ';' || b == '\\' || b == '?' || b == '#') {
				return true;
			}
		}
	}
	return false;
}

bool HasEncodedControlByte(std::string_view s) {
	for (size_t i = 0; i + 2U < s.size(); ++i) {
		if (s[i] != '%') {
			continue;
		}
		uint8_t hi = 0;
		uint8_t lo = 0;
		if (DecodeHexDigit(s[i + 1U], hi) && DecodeHexDigit(s[i + 2U], lo)) {
			const uint8_t b = static_cast<uint8_t>((hi << 4U) | lo);
			if (b <= 0x1FU || b == 0x7FU) {
				return true;
			}
		}
	}
	return false;
}

bool StrictPercentDecodeOnce(std::string_view s, std::string &out, std::string &out_error) {
	if (!IsValidUtf8(s)) {
		out_error = "invalid UTF-8 input";
		return false;
	}
	if (HasMalformedPercent(s)) {
		out_error = "malformed percent-encoding sequence";
		return false;
	}
	out.clear();
	out.reserve(s.size());
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] == '%') {
			const uint8_t hi = static_cast<uint8_t>(HexValue(static_cast<uint8_t>(s[i + 1U])));
			const uint8_t lo = static_cast<uint8_t>(HexValue(static_cast<uint8_t>(s[i + 2U])));
			out.push_back(static_cast<char>((hi << 4U) | lo));
			i += 2U;
		} else {
			out.push_back(s[i]);
		}
	}
	if (!IsValidUtf8(out)) {
		out_error = "invalid UTF-8 sequence in percent-encoding";
		return false;
	}
	return true;
}

bool InspectMultiPassPercent(std::string_view value, std::vector<std::string> &out_passes, bool &out_exceeded,
                             std::string &out_error) {
	out_passes.clear();
	out_exceeded = false;
	if (!IsValidUtf8(value)) {
		out_error = "value must be valid UTF-8";
		return false;
	}
	out_passes.emplace_back(value);
	if (value.find('%') == std::string_view::npos) {
		return true;
	}

	for (size_t pass = 0; pass < kMaxDecodePasses; ++pass) {
		std::string decoded;
		if (!StrictPercentDecodeOnce(out_passes.back(), decoded, out_error)) {
			return false;
		}
		if (decoded == out_passes.back()) {
			return true;
		}
		out_passes.push_back(std::move(decoded));
	}

	if (out_passes.back().find('%') != std::string::npos) {
		std::string probe;
		if (!StrictPercentDecodeOnce(out_passes.back(), probe, out_error)) {
			return false;
		}
		if (probe != out_passes.back()) {
			out_exceeded = true;
		}
	}
	return true;
}

bool HasDotSegment(std::string_view path) {
	size_t pos = 0;
	while (pos <= path.size()) {
		const size_t slash = path.find('/', pos);
		const std::string_view seg =
		    (slash == std::string_view::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
		if (seg == "." || seg == "..") {
			return true;
		}
		if (slash == std::string_view::npos) {
			break;
		}
		pos = slash + 1U;
	}
	return false;
}

std::string NormalizeRouteCandidate(std::string_view path) {
	std::string lowered = ToLowerAsciiString(path);
	if (lowered.size() > 1U && lowered.back() == '/') {
		lowered.pop_back();
	}
	return lowered;
}

bool MatchesRoutePrefix(std::string_view normalized_lower_path, std::string_view prefix) {
	if (normalized_lower_path == prefix) {
		return true;
	}
	return normalized_lower_path.size() > prefix.size() &&
	       normalized_lower_path.compare(0, prefix.size(), prefix) == 0 &&
	       normalized_lower_path[prefix.size()] == '/';
}

bool ValidateSingleRoutePass(const KeyMetadata &meta, std::string_view candidate_path, std::string &out_error) {
	const std::string normalized = NormalizeRouteCandidate(candidate_path);

	if (MatchesRoutePrefix(normalized, "/v1/time")) {
		out_error = "GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key";
		return false;
	}

	if (MatchesRoutePrefix(normalized, "/v1/sandbox")) {
		if (meta.env != KeyEnv::Test) {
			out_error = "sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret";
			return false;
		}
		if (MatchesRoutePrefix(normalized, "/v1/sandbox/withdrawals") ||
		    MatchesRoutePrefix(normalized, "/v1/sandbox/balances")) {
			if (meta.role != KeyRole::Payout) {
				out_error = "sandbox withdrawal and balance routes require a Payout key (rk_test_*)";
				return false;
			}
			return true;
		}
		if (MatchesRoutePrefix(normalized, "/v1/sandbox/invoices") ||
		    MatchesRoutePrefix(normalized, "/v1/sandbox/payment-channels") ||
		    MatchesRoutePrefix(normalized, "/v1/sandbox/payment-channel-deposits") ||
		    MatchesRoutePrefix(normalized, "/v1/sandbox/refunds")) {
			if (meta.role != KeyRole::Payment) {
				out_error = "sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*)";
				return false;
			}
			return true;
		}
		out_error = "unrecognized sandbox route rejected (fail-closed)";
		return false;
	}

	if (MatchesRoutePrefix(normalized, "/v1/balances") || MatchesRoutePrefix(normalized, "/v1/withdrawals")) {
		if (meta.role != KeyRole::Payout) {
			out_error = "balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*)";
			return false;
		}
		return true;
	}

	if (MatchesRoutePrefix(normalized, "/v1/invoices") || MatchesRoutePrefix(normalized, "/v1/payment-channels") ||
	    MatchesRoutePrefix(normalized, "/v1/payment-channel-deposits") ||
	    MatchesRoutePrefix(normalized, "/v1/refunds")) {
		if (meta.role != KeyRole::Payment) {
			out_error = "invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*)";
			return false;
		}
	}
	return true;
}

bool RejectCredentialPrefixInValue(std::string_view value, std::string_view label, std::string &out_error) {
	if (value.empty()) {
		return true;
	}
	if (HasControlOrC1(value)) {
		out_error = std::string(label) + " must not contain control characters";
		return false;
	}
	if (ContainsAnchoredSecretPrefix(value)) {
		out_error = std::string(label) + " must not contain Paymos credential prefixes";
		return false;
	}
	std::vector<MappedView> views;
	bool exceeded = false;
	BuildMappedViews(SafeUtf8(value), views, exceeded);
	if (exceeded) {
		out_error = std::string(label) + " contains excessive nested percent-encoding";
		return false;
	}
	for (const MappedView &v : views) {
		if (HasControlOrC1(v.text)) {
			out_error = std::string(label) + " must not contain encoded control characters";
			return false;
		}
		if (ContainsAnchoredSecretPrefix(v.text)) {
			out_error = std::string(label) + " must not contain encoded Paymos credential prefixes";
			return false;
		}
	}
	return true;
}

bool RejectActiveSecretInComponent(std::string_view component, std::string_view api_secret, std::string_view label,
                                   std::string &out_error) {
	if (component.empty() || api_secret.empty()) {
		return true;
	}
	const std::string encoded_upper = Rfc3986Encode(api_secret);
	const std::string encoded_lower = ToLowerAsciiString(encoded_upper);
	if (component.find(api_secret) != std::string_view::npos ||
	    component.find(encoded_upper) != std::string_view::npos ||
	    component.find(encoded_lower) != std::string_view::npos) {
		out_error = std::string(label) + " must not contain the API signing secret";
		return false;
	}

	std::vector<MappedView> views;
	bool exceeded = false;
	BuildMappedViews(SafeUtf8(component), views, exceeded);
	if (exceeded) {
		out_error = std::string(label) + " contains excessive nested percent-encoding";
		return false;
	}
	for (const MappedView &v : views) {
		if (v.text.find(api_secret) != std::string::npos || v.text.find(encoded_upper) != std::string::npos ||
		    v.text.find(encoded_lower) != std::string::npos) {
			out_error = std::string(label) + " must not contain an encoded API signing secret";
			return false;
		}
	}
	return true;
}

bool IsSafeErrorCodeToken(std::string_view code) {
	if (code.empty() || code.size() > 64U) {
		return false;
	}
	const char first = code.front();
	const bool first_ok = (first >= 'a' && first <= 'z') || (first >= '0' && first <= '9');
	if (!first_ok) {
		return false;
	}
	for (char c : code) {
		const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
		if (!ok) {
			return false;
		}
	}
	if (ContainsAnchoredSecretPrefix(code)) {
		return false;
	}
	return RedactSecrets(code) == code;
}

bool IsSafeProblemTypeUri(std::string_view uri) {
	if (uri.empty() || uri.size() > 512U) {
		return false;
	}
	if (uri == "about:blank") {
		return true;
	}
	if (!IsPrintableAsciiOnly(uri)) {
		return false;
	}
	if (uri.find('\\') != std::string_view::npos || uri.find('@') != std::string_view::npos ||
	    uri.find('?') != std::string_view::npos) {
		return false;
	}
	static constexpr std::string_view kHostPrefix = "https://paymos.io";
	if (uri.size() < kHostPrefix.size() || uri.substr(0, kHostPrefix.size()) != kHostPrefix) {
		return false;
	}
	const std::string_view rest = uri.substr(kHostPrefix.size());
	std::string_view path_part = "/";
	std::string_view fragment_part;
	if (!rest.empty()) {
		if (rest[0] == '/') {
			const size_t hash = rest.find('#');
			if (hash != std::string_view::npos) {
				path_part = rest.substr(0, hash);
				fragment_part = rest.substr(hash + 1U);
			} else {
				path_part = rest;
			}
		} else if (rest[0] == '#') {
			fragment_part = rest.substr(1U);
		} else {
			return false;
		}
	}
	std::string path_err;
	if (!ValidateRequestPath(path_part, path_err)) {
		return false;
	}
	if (!fragment_part.empty()) {
		if (fragment_part.size() > 128U) {
			return false;
		}
		for (char c : fragment_part) {
			const bool ok = IsAsciiAlnum(static_cast<uint8_t>(c)) || c == '_' || c == '.' || c == '-';
			if (!ok) {
				return false;
			}
		}
	}
	std::vector<std::string> passes;
	bool exceeded = false;
	std::string pct_err;
	if (!InspectMultiPassPercent(uri, passes, exceeded, pct_err) || exceeded) {
		return false;
	}
	for (const std::string &cand : passes) {
		if (HasControlOrC1(cand) || ContainsAnchoredSecretPrefix(cand) || RedactSecrets(cand) != cand) {
			return false;
		}
	}
	return true;
}

bool RequireNoControlAndTrim(std::string_view raw, std::string_view field_name, std::string_view &out_trimmed,
                             std::string &out_error) {
	if (raw.empty() || !IsValidUtf8(raw) || HasControlOrC1(raw)) {
		out_error = std::string(field_name) + " must be valid UTF-8 without control characters";
		return false;
	}
	out_trimmed = TrimAsciiSpaces(raw);
	if (out_trimmed.empty()) {
		out_error = std::string(field_name) + " must not be blank";
		return false;
	}
	return true;
}

std::string SanitizeRedactedText(std::string_view input,
                                 const std::vector<std::string_view> &explicit_secrets = {}) {
	if (input.empty()) {
		return "";
	}
	const std::string pass1 = RedactSecrets(input, explicit_secrets);
	const std::string scrubbed = ScrubControlChars(pass1);
	return RedactSecrets(scrubbed, explicit_secrets);
}

bool ValidateExternalIdCommon(std::string_view raw, size_t max_utf16, std::string_view field_name,
                              std::string &out_clean, std::string &out_error) {
	if (raw.empty() || !IsValidUtf8(raw) || HasControlOrC1(raw)) {
		out_error = std::string(field_name) + " must be valid UTF-8 without control characters";
		return false;
	}
	const std::string_view trimmed = TrimAsciiSpaces(raw);
	if (trimmed.empty()) {
		out_error = std::string(field_name) + " must not be blank";
		return false;
	}
	size_t scalars = 0;
	size_t utf16_units = 0;
	if (!CountUtf8Metrics(trimmed, scalars, utf16_units) || utf16_units > max_utf16) {
		out_error = std::string(field_name) + " exceeds maximum UTF-16 code-unit length";
		return false;
	}
	if (HasPrefixAsciiFold(trimmed, "wgt_")) {
		out_error = std::string(field_name) + " must not start with the reserved 'wgt_' prefix";
		return false;
	}
	out_clean.assign(trimmed.data(), trimmed.size());
	return true;
}

bool ValidateDecimalStringStrict(std::string_view amount, size_t max_int_digits, size_t max_frac_digits,
                                 bool allow_zero, std::string &out_error) {
	if (amount.empty()) {
		out_error = "amount is required";
		return false;
	}
	if (!IsPrintableAsciiOnly(amount)) {
		out_error = "amount must be a decimal string without whitespace or control characters";
		return false;
	}
	std::string_view int_part = amount;
	std::string_view frac_part;
	const size_t dot = amount.find('.');
	if (dot != std::string_view::npos) {
		if (amount.find('.', dot + 1U) != std::string_view::npos) {
			out_error = "amount must contain at most one decimal point";
			return false;
		}
		int_part = amount.substr(0, dot);
		frac_part = amount.substr(dot + 1U);
		if (int_part.empty() || frac_part.empty()) {
			out_error = "amount must have digits on both sides of the decimal point";
			return false;
		}
		if (max_frac_digits == 0U) {
			out_error = "currency does not allow fractional digits";
			return false;
		}
		if (frac_part.size() > max_frac_digits) {
			out_error = "amount exceeds allowed decimal places";
			return false;
		}
	}
	if (int_part.empty() || int_part.size() > max_int_digits) {
		out_error = "amount integer part length is out of range";
		return false;
	}
	if (int_part.size() > 1U && int_part[0] == '0') {
		out_error = "amount must not contain leading zeros";
		return false;
	}
	bool has_non_zero = false;
	for (char c : int_part) {
		if (c < '0' || c > '9') {
			out_error = "amount must contain ASCII digits only";
			return false;
		}
		if (c != '0') {
			has_non_zero = true;
		}
	}
	for (char c : frac_part) {
		if (c < '0' || c > '9') {
			out_error = "amount fractional part must contain ASCII digits only";
			return false;
		}
		if (c != '0') {
			has_non_zero = true;
		}
	}
	if (!allow_zero && !has_non_zero) {
		out_error = "amount must be strictly greater than zero";
		return false;
	}
	return true;
}

// ---------------------------------------------------------------------------
// Minimal Strict RFC 8259 JSON Reader for ProblemDetails (Zero Dependencies)
// ---------------------------------------------------------------------------

size_t SkipJsonWhitespace(std::string_view s, size_t i) {
	while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
		++i;
	}
	return i;
}

class JsonReader {
public:
	explicit JsonReader(std::string_view input) : s_(input), pos_(0) {}

	void SkipWs() { pos_ = SkipJsonWhitespace(s_, pos_); }
	bool AtEnd() const { return pos_ >= s_.size(); }

	bool Consume(char expected) {
		SkipWs();
		if (pos_ < s_.size() && s_[pos_] == expected) {
			++pos_;
			return true;
		}
		return false;
	}

	bool ParseHex4(uint16_t &out) {
		if (s_.size() - pos_ < 4U) {
			return false;
		}
		uint16_t val = 0;
		for (size_t i = 0; i < 4U; ++i) {
			uint8_t nibble = 0;
			if (!DecodeHexDigit(s_[pos_ + i], nibble)) {
				return false;
			}
			val = static_cast<uint16_t>((static_cast<uint32_t>(val) << 4U) | nibble);
		}
		pos_ += 4U;
		out = val;
		return true;
	}

	bool SkipString() {
		SkipWs();
		if (pos_ >= s_.size() || s_[pos_] != '"') {
			return false;
		}
		++pos_;
		while (pos_ < s_.size()) {
			const uint8_t b = static_cast<uint8_t>(s_[pos_]);
			if (b == '"') {
				++pos_;
				return true;
			}
			if (b < 0x20U) {
				return false;
			}
			if (b == '\\') {
				++pos_;
				if (pos_ >= s_.size()) {
					return false;
				}
				const char esc = s_[pos_++];
				switch (esc) {
				case '"':
				case '\\':
				case '/':
				case 'b':
				case 'f':
				case 'n':
				case 'r':
				case 't':
					break;
				case 'u': {
					uint16_t unit1 = 0;
					if (!ParseHex4(unit1)) {
						return false;
					}
					if (unit1 >= 0xD800U && unit1 <= 0xDBFFU) {
						if (s_.size() - pos_ < 2U || s_[pos_] != '\\' || s_[pos_ + 1U] != 'u') {
							return false;
						}
						pos_ += 2U;
						uint16_t unit2 = 0;
						if (!ParseHex4(unit2) || unit2 < 0xDC00U || unit2 > 0xDFFFU) {
							return false;
						}
					} else if (unit1 >= 0xDC00U && unit1 <= 0xDFFFU) {
						return false;
					}
					break;
				}
				default:
					return false;
				}
				continue;
			}
			if (b <= 0x7FU) {
				++pos_;
				continue;
			}
			uint32_t cp = 0;
			size_t seq_len = 0;
			if (!DecodeUtf8CodePoint(s_, pos_, cp, seq_len)) {
				return false;
			}
			pos_ += seq_len;
		}
		return false;
	}

	bool ParseString(std::string &out) {
		SkipWs();
		if (pos_ >= s_.size() || s_[pos_] != '"') {
			return false;
		}
		++pos_;
		out.clear();
		while (pos_ < s_.size()) {
			const uint8_t b = static_cast<uint8_t>(s_[pos_]);
			if (b == '"') {
				++pos_;
				return IsValidUtf8(out);
			}
			if (b < 0x20U) {
				return false;
			}
			if (b != '\\') {
				out.push_back(static_cast<char>(b));
				++pos_;
				continue;
			}
			++pos_;
			if (pos_ >= s_.size()) {
				return false;
			}
			const char esc = s_[pos_++];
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
				uint16_t unit1 = 0;
				if (!ParseHex4(unit1)) {
					return false;
				}
				if (unit1 >= 0xD800U && unit1 <= 0xDBFFU) {
					if (s_.size() - pos_ < 2U || s_[pos_] != '\\' || s_[pos_ + 1U] != 'u') {
						return false;
					}
					pos_ += 2U;
					uint16_t unit2 = 0;
					if (!ParseHex4(unit2) || unit2 < 0xDC00U || unit2 > 0xDFFFU) {
						return false;
					}
					const uint32_t cp =
					    0x10000U + ((static_cast<uint32_t>(unit1 - 0xD800U) << 10U) | (unit2 - 0xDC00U));
					AppendUtf8CodePoint(out, cp);
				} else if (unit1 >= 0xDC00U && unit1 <= 0xDFFFU) {
					return false;
				} else {
					AppendUtf8CodePoint(out, static_cast<uint32_t>(unit1));
				}
				break;
			}
			default:
				return false;
			}
		}
		return false;
	}

	bool ParseNull() {
		SkipWs();
		if (s_.substr(pos_, 4U) == "null") {
			pos_ += 4U;
			return true;
		}
		return false;
	}

	bool ParseInt32(int32_t &out) {
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		const size_t start = pos_;
		bool negative = false;
		if (s_[pos_] == '-') {
			negative = true;
			++pos_;
		}
		if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
			pos_ = start;
			return false;
		}
		if (s_[pos_] == '0' && pos_ + 1U < s_.size() && s_[pos_ + 1U] >= '0' && s_[pos_ + 1U] <= '9') {
			return false;
		}
		int64_t acc = 0;
		while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
			const int64_t digit = static_cast<int64_t>(s_[pos_] - '0');
			if (acc > (static_cast<int64_t>(INT32_MAX) + 1 - digit) / 10) {
				return false;
			}
			acc = acc * 10 + digit;
			++pos_;
		}
		if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
			return false;
		}
		const int64_t signed_val = negative ? -acc : acc;
		if (signed_val < static_cast<int64_t>(INT32_MIN) || signed_val > static_cast<int64_t>(INT32_MAX)) {
			return false;
		}
		out = static_cast<int32_t>(signed_val);
		return true;
	}

	bool SkipNumber() {
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		if (s_[pos_] == '-') {
			++pos_;
		}
		if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
			return false;
		}
		if (s_[pos_] == '0') {
			++pos_;
		} else {
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		if (pos_ < s_.size() && s_[pos_] == '.') {
			++pos_;
			if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
				return false;
			}
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
			++pos_;
			if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) {
				++pos_;
			}
			if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
				return false;
			}
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		return true;
	}

	bool SkipValue(size_t depth) {
		if (depth > kMaxJsonNestingDepth) {
			return false;
		}
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		const char c = s_[pos_];
		if (c == '"') {
			return SkipString();
		}
		if (c == '{') {
			++pos_;
			SkipWs();
			if (Consume('}')) {
				return true;
			}
			while (true) {
				if (!SkipString() || !Consume(':') || !SkipValue(depth + 1U)) {
					return false;
				}
				if (Consume('}')) {
					return true;
				}
				if (!Consume(',')) {
					return false;
				}
			}
		}
		if (c == '[') {
			++pos_;
			SkipWs();
			if (Consume(']')) {
				return true;
			}
			while (true) {
				if (!SkipValue(depth + 1U)) {
					return false;
				}
				if (Consume(']')) {
					return true;
				}
				if (!Consume(',')) {
					return false;
				}
			}
		}
		if (s_.substr(pos_, 4U) == "true") {
			pos_ += 4U;
			return true;
		}
		if (s_.substr(pos_, 5U) == "false") {
			pos_ += 5U;
			return true;
		}
		if (s_.substr(pos_, 4U) == "null") {
			pos_ += 4U;
			return true;
		}
		return SkipNumber();
	}

private:
	std::string_view s_;
	size_t pos_;
};

} // namespace

// ---------------------------------------------------------------------------
// SHA-256 & HMAC-SHA256
// ---------------------------------------------------------------------------

void Sha256::ResetState() {
	state_[0] = 0x6a09e667U;
	state_[1] = 0xbb67ae85U;
	state_[2] = 0x3c6ef372U;
	state_[3] = 0xa54ff53aU;
	state_[4] = 0x510e527fU;
	state_[5] = 0x9b05688cU;
	state_[6] = 0x1f83d9abU;
	state_[7] = 0x5be0cd19U;
	std::memset(block_, 0, sizeof(block_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = false;
}

Sha256::Sha256() : state_{}, block_{}, block_len_(0), total_bytes_(0), finalized_(false) {
	ResetState();
}

Sha256::~Sha256() {
	SecureZero(block_, sizeof(block_));
	SecureZero(state_, sizeof(state_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = true;
}

void Sha256::Compress(const uint8_t block[kSha256BlockSize]) {
	uint32_t w[64];
	for (size_t i = 0; i < 16U; ++i) {
		w[i] = (static_cast<uint32_t>(block[i * 4U]) << 24U) | (static_cast<uint32_t>(block[i * 4U + 1U]) << 16U) |
		       (static_cast<uint32_t>(block[i * 4U + 2U]) << 8U) | static_cast<uint32_t>(block[i * 4U + 3U]);
	}
	for (size_t i = 16U; i < 64U; ++i) {
		const uint32_t s0 = RotR(w[i - 15U], 7U) ^ RotR(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
		const uint32_t s1 = RotR(w[i - 2U], 17U) ^ RotR(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
		w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
	}

	uint32_t a = state_[0];
	uint32_t b = state_[1];
	uint32_t c = state_[2];
	uint32_t d = state_[3];
	uint32_t e = state_[4];
	uint32_t f = state_[5];
	uint32_t g = state_[6];
	uint32_t h = state_[7];

	for (size_t i = 0; i < 64U; ++i) {
		const uint32_t s1 = RotR(e, 6U) ^ RotR(e, 11U) ^ RotR(e, 25U);
		const uint32_t ch = (e & f) ^ ((~e) & g);
		const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
		const uint32_t s0 = RotR(a, 2U) ^ RotR(a, 13U) ^ RotR(a, 22U);
		const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		const uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state_[0] += a;
	state_[1] += b;
	state_[2] += c;
	state_[3] += d;
	state_[4] += e;
	state_[5] += f;
	state_[6] += g;
	state_[7] += h;

	SecureZero(w, sizeof(w));
}

void Sha256::Update(const uint8_t *data, size_t length) {
	if (finalized_) {
		ResetState();
	}
	if (length == 0U || data == nullptr) {
		return;
	}
	total_bytes_ += static_cast<uint64_t>(length);
	size_t offset = 0;

	if (block_len_ > 0U) {
		const size_t space = kSha256BlockSize - block_len_;
		const size_t to_copy = MinSize(space, length);
		std::memcpy(block_ + block_len_, data, to_copy);
		block_len_ += to_copy;
		offset += to_copy;
		if (block_len_ == kSha256BlockSize) {
			Compress(block_);
			block_len_ = 0;
		}
	}

	while (length - offset >= kSha256BlockSize) {
		Compress(data + offset);
		offset += kSha256BlockSize;
	}

	if (offset < length) {
		block_len_ = length - offset;
		std::memcpy(block_, data + offset, block_len_);
	}
}

void Sha256::Update(std::string_view data) {
	if (finalized_) {
		ResetState();
	}
	if (!data.empty()) {
		Update(reinterpret_cast<const uint8_t *>(data.data()), data.size());
	}
}

std::array<uint8_t, kSha256DigestSize> Sha256::Finalize() {
	if (finalized_) {
		ResetState();
	}
	const uint64_t total_bits = total_bytes_ << 3U;

	block_[block_len_++] = 0x80U;
	if (block_len_ > 56U) {
		if (block_len_ < kSha256BlockSize) {
			std::memset(block_ + block_len_, 0, kSha256BlockSize - block_len_);
		}
		Compress(block_);
		block_len_ = 0;
	}
	if (block_len_ < 56U) {
		std::memset(block_ + block_len_, 0, 56U - block_len_);
	}
	for (size_t i = 0; i < 8U; ++i) {
		block_[56U + i] = static_cast<uint8_t>((total_bits >> (56U - i * 8U)) & 0xFFU);
	}
	Compress(block_);

	std::array<uint8_t, kSha256DigestSize> digest{};
	for (size_t i = 0; i < 8U; ++i) {
		digest[i * 4U] = static_cast<uint8_t>((state_[i] >> 24U) & 0xFFU);
		digest[i * 4U + 1U] = static_cast<uint8_t>((state_[i] >> 16U) & 0xFFU);
		digest[i * 4U + 2U] = static_cast<uint8_t>((state_[i] >> 8U) & 0xFFU);
		digest[i * 4U + 3U] = static_cast<uint8_t>(state_[i] & 0xFFU);
	}

	SecureZero(block_, sizeof(block_));
	SecureZero(state_, sizeof(state_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = true;
	return digest;
}

HmacSha256::HmacSha256(std::string_view key) : inner_(), opad_{}, finalized_(false) {
	std::array<uint8_t, kSha256BlockSize> key_block{};
	if (key.size() > kSha256BlockSize) {
		auto hashed_key = Sha256Bytes(key);
		std::memcpy(key_block.data(), hashed_key.data(), kSha256DigestSize);
		SecureZero(hashed_key.data(), hashed_key.size());
	} else if (!key.empty()) {
		std::memcpy(key_block.data(), key.data(), key.size());
	}

	std::array<uint8_t, kSha256BlockSize> ipad{};
	for (size_t i = 0; i < kSha256BlockSize; ++i) {
		ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
		opad_[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
	}

	inner_.Update(ipad.data(), ipad.size());
	SecureZero(key_block.data(), key_block.size());
	SecureZero(ipad.data(), ipad.size());
}

HmacSha256::~HmacSha256() {
	SecureZero(opad_.data(), opad_.size());
	finalized_ = true;
}

void HmacSha256::Update(const uint8_t *data, size_t length) {
	if (finalized_) {
		return;
	}
	inner_.Update(data, length);
}

void HmacSha256::Update(std::string_view data) {
	if (finalized_) {
		return;
	}
	inner_.Update(data);
}

std::array<uint8_t, kSha256DigestSize> HmacSha256::Finalize() {
	if (finalized_) {
		return {};
	}
	finalized_ = true;
	auto inner_digest = inner_.Finalize();
	Sha256 outer;
	outer.Update(opad_.data(), opad_.size());
	outer.Update(inner_digest.data(), inner_digest.size());
	auto mac = outer.Finalize();
	SecureZero(inner_digest.data(), inner_digest.size());
	SecureZero(opad_.data(), opad_.size());
	return mac;
}

std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data) {
	Sha256 hasher;
	hasher.Update(data);
	return hasher.Finalize();
}

std::string BytesToHexLower(const uint8_t *data, size_t length) {
	static constexpr char kHexDigits[] = "0123456789abcdef";
	if (length == 0U || data == nullptr) {
		return "";
	}
	std::string out;
	out.resize(length * 2U);
	for (size_t i = 0; i < length; ++i) {
		out[i * 2U] = kHexDigits[(data[i] >> 4U) & 0x0FU];
		out[i * 2U + 1U] = kHexDigits[data[i] & 0x0FU];
	}
	return out;
}

std::string Sha256HexLower(std::string_view data) {
	const auto digest = Sha256Bytes(data);
	return BytesToHexLower(digest.data(), digest.size());
}

std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message) {
	HmacSha256 mac(key);
	mac.Update(message);
	return mac.Finalize();
}

std::string HmacSha256HexLower(std::string_view key, std::string_view message) {
	const auto digest = HmacSha256Bytes(key, message);
	return BytesToHexLower(digest.data(), digest.size());
}

std::string Base64Encode(const uint8_t *data, size_t length) {
	static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (length == 0U || data == nullptr) {
		return "";
	}
	std::string out;
	out.reserve(((length + 2U) / 3U) * 4U);

	size_t i = 0;
	while (length - i >= 3U) {
		const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16U) |
		                        (static_cast<uint32_t>(data[i + 1U]) << 8U) | static_cast<uint32_t>(data[i + 2U]);
		out.push_back(kTable[(triple >> 18U) & 0x3FU]);
		out.push_back(kTable[(triple >> 12U) & 0x3FU]);
		out.push_back(kTable[(triple >> 6U) & 0x3FU]);
		out.push_back(kTable[triple & 0x3FU]);
		i += 3U;
	}

	const size_t rem = length - i;
	if (rem == 1U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[(b0 & 0x03U) << 4U]);
		out.push_back('=');
		out.push_back('=');
	} else if (rem == 2U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		const uint32_t b1 = static_cast<uint32_t>(data[i + 1U]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[((b0 & 0x03U) << 4U) | ((b1 >> 4U) & 0x0FU)]);
		out.push_back(kTable[(b1 & 0x0FU) << 2U]);
		out.push_back('=');
	}
	return out;
}

bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length) {
	return ConstantTimeEqualByteMask(a, b, length) == 1U;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) {
	if (a.size() != b.size()) {
		return false;
	}
	return ConstantTimeEquals(reinterpret_cast<const uint8_t *>(a.data()),
	                          reinterpret_cast<const uint8_t *>(b.data()), a.size());
}

// ---------------------------------------------------------------------------
// API Origin Lock, Credentials, Route Isolation & Canonical Request Signing
// ---------------------------------------------------------------------------

bool ValidateApiBaseUrl(std::string_view base_url, std::string &out_normalized, std::string &out_error,
                        bool allow_loopback_http) {
	out_normalized.clear();
	if (base_url.empty() || base_url.size() > kMaxUrlLength) {
		out_error = "base_url must be https://api.paymos.io";
		return false;
	}
	if (!IsPrintableAsciiOnly(base_url) || HasControlOrC1(base_url)) {
		out_error = "base_url must be printable ASCII without whitespace or control characters";
		return false;
	}
	if (base_url.find('?') != std::string_view::npos || base_url.find('#') != std::string_view::npos ||
	    base_url.find('\\') != std::string_view::npos || base_url.find('@') != std::string_view::npos) {
		out_error = "base_url must not contain userinfo, query, fragment, or backslashes";
		return false;
	}
	if (base_url == kApiBaseUrl || base_url == "https://api.paymos.io/") {
		out_normalized.assign(kApiBaseUrl.data(), kApiBaseUrl.size());
		return true;
	}

	if (allow_loopback_http) {
		static constexpr std::array<std::string_view, 3> kLoopbackPrefixes = {{
		    "http://127.0.0.1:",
		    "http://localhost:",
		    "http://[::1]:",
		}};
		for (std::string_view prefix : kLoopbackPrefixes) {
			if (base_url.size() > prefix.size() && base_url.compare(0, prefix.size(), prefix) == 0) {
				std::string_view port_part = base_url.substr(prefix.size());
				if (!port_part.empty() && port_part.back() == '/') {
					port_part.remove_suffix(1U);
				}
				int64_t port = 0;
				if (ParsePositiveInt64Strict(port_part, 65535LL, port)) {
					out_normalized.reserve(prefix.size() + port_part.size());
					out_normalized.append(prefix.data(), prefix.size());
					out_normalized.append(port_part.data(), port_part.size());
					return true;
				}
			}
		}
	}

	out_error = "untrusted API base_url rejected: locked strictly to https://api.paymos.io";
	return false;
}

bool ValidateApiKey(std::string_view api_key, KeyMetadata &out_meta, std::string &out_error) {
	if (api_key.empty()) {
		out_error = "api_key is required";
		return false;
	}
	if (api_key.size() > kMaxCredentialBytes) {
		out_error = "api_key exceeds maximum length";
		return false;
	}
	if (!IsValidUtf8(api_key) || HasWhitespaceOrControl(api_key) || !IsPrintableAsciiOnly(api_key) ||
	    api_key.find(':') != std::string_view::npos) {
		out_error = "api_key must contain printable ASCII without ':', whitespace, or controls";
		return false;
	}
	if (HasPrefixAsciiFold(api_key, "wgt_")) {
		out_error = "widget tokens (wgt_*) cannot be used for Merchant API HMAC authentication";
		return false;
	}
	if (HasPrefixAsciiFold(api_key, "sk_") || HasPrefixAsciiFold(api_key, "rs_")) {
		out_error = "API secret was provided where an API key (pk_* or rk_*) is required";
		return false;
	}
	if (HasPrefixAsciiFold(api_key, "whsec_")) {
		out_error = "webhook signing secret (whsec_*) cannot be used as an API key";
		return false;
	}

	std::string_view suffix;
	if (api_key.size() > 8U && api_key.substr(0, 8U) == "pk_live_") {
		out_meta = {KeyRole::Payment, KeyEnv::Live};
		suffix = api_key.substr(8U);
	} else if (api_key.size() > 8U && api_key.substr(0, 8U) == "pk_test_") {
		out_meta = {KeyRole::Payment, KeyEnv::Test};
		suffix = api_key.substr(8U);
	} else if (api_key.size() > 8U && api_key.substr(0, 8U) == "rk_live_") {
		out_meta = {KeyRole::Payout, KeyEnv::Live};
		suffix = api_key.substr(8U);
	} else if (api_key.size() > 8U && api_key.substr(0, 8U) == "rk_test_") {
		out_meta = {KeyRole::Payout, KeyEnv::Test};
		suffix = api_key.substr(8U);
	} else {
		out_error = "api_key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_";
		return false;
	}

	if (suffix.empty()) {
		out_error = "api_key must include key material after its prefix";
		return false;
	}
	return true;
}

bool ValidateApiSecret(std::string_view api_secret, KeyEnv &out_env, std::string &out_error) {
	out_env = KeyEnv::Unknown;
	if (api_secret.empty()) {
		out_error = "api_secret is required";
		return false;
	}
	if (api_secret.size() > kMaxCredentialBytes) {
		out_error = "api_secret exceeds maximum length";
		return false;
	}
	if (!IsValidUtf8(api_secret) || HasWhitespaceOrControl(api_secret) || !IsPrintableAsciiOnly(api_secret)) {
		out_error = "api_secret must contain printable non-whitespace ASCII without control characters";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "wgt_")) {
		out_error = "widget tokens (wgt_*) cannot be used as an API secret";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "pk_") || HasPrefixAsciiFold(api_secret, "rk_")) {
		out_error = "API key was provided where an API secret is required";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "whsec_")) {
		out_error = "webhook signing secret (whsec_*) cannot be used as an API secret";
		return false;
	}

	if (api_secret.size() > 8U && api_secret.substr(0, 8U) == "sk_live_") {
		out_env = KeyEnv::Live;
		return true;
	}
	if (api_secret.size() > 8U && api_secret.substr(0, 8U) == "sk_test_") {
		out_env = KeyEnv::Test;
		return true;
	}
	out_error = "api_secret must use a strict lowercase prefix: sk_live_ or sk_test_";
	return false;
}

bool ValidateCredentials(std::string_view api_key, std::string_view api_secret, KeyMetadata &out_meta,
                         std::string &out_error) {
	if (!ValidateApiKey(api_key, out_meta, out_error)) {
		return false;
	}
	KeyEnv secret_env = KeyEnv::Unknown;
	if (!ValidateApiSecret(api_secret, secret_env, out_error)) {
		return false;
	}
	if (secret_env != out_meta.env) {
		out_error = "API key and API secret environments must match (live with sk_live_, test with sk_test_)";
		return false;
	}
	return true;
}

bool ValidateWebhookSecret(std::string_view secret, std::string &out_error) {
	if (secret.empty()) {
		out_error = "webhook secret is required";
		return false;
	}
	if (secret.size() > kMaxCredentialBytes) {
		out_error = "webhook secret exceeds maximum length";
		return false;
	}
	if (!IsValidUtf8(secret) || HasWhitespaceOrControl(secret) || !IsPrintableAsciiOnly(secret)) {
		out_error = "webhook secret must contain printable ASCII without whitespace or controls";
		return false;
	}
	if (secret.size() <= 6U || secret.substr(0, 6U) != "whsec_") {
		out_error = "webhook secret must match whsec_<printable-ascii>";
		return false;
	}
	if (EqualsAsciiFold(secret, "whsec_live_") || EqualsAsciiFold(secret, "whsec_test_")) {
		out_error = "webhook secret must include secret material after prefix";
		return false;
	}
	return true;
}

std::string Rfc3986Encode(std::string_view input) {
	static constexpr char kUpperHex[] = "0123456789ABCDEF";
	std::string out;
	out.reserve(input.size());
	for (char ch : input) {
		const uint8_t b = static_cast<uint8_t>(ch);
		const bool unreserved = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		                        b == '-' || b == '_' || b == '.' || b == '~';
		if (unreserved) {
			out.push_back(ch);
		} else {
			out.push_back('%');
			out.push_back(kUpperHex[(b >> 4U) & 0x0FU]);
			out.push_back(kUpperHex[b & 0x0FU]);
		}
	}
	return out;
}

bool CanonicalizeQuery(const std::vector<QueryParam> &params, std::string &out_query, std::string &out_error) {
	out_query.clear();
	if (params.empty()) {
		return true;
	}
	std::vector<std::pair<std::string, std::string>> encoded_pairs;
	encoded_pairs.reserve(params.size());
	for (const QueryParam &p : params) {
		if (p.key.empty() || !IsValidUtf8(p.key) || HasControlOrC1(p.key)) {
			out_error = "query parameter key must be non-empty valid UTF-8 without controls";
			return false;
		}
		if (p.value.empty() || !IsValidUtf8(p.value) || HasControlOrC1(p.value)) {
			out_error = "query parameter value must be non-empty valid UTF-8 without controls";
			return false;
		}
		if (!RejectCredentialPrefixInValue(p.key, "Query parameter key", out_error)) {
			return false;
		}
		if (!RejectCredentialPrefixInValue(p.value, "Query parameter value", out_error)) {
			return false;
		}
		encoded_pairs.emplace_back(Rfc3986Encode(p.key), Rfc3986Encode(p.value));
	}

	std::sort(encoded_pairs.begin(), encoded_pairs.end());
	for (size_t i = 0; i < encoded_pairs.size(); ++i) {
		out_query.push_back(i == 0U ? '?' : '&');
		out_query.append(encoded_pairs[i].first);
		out_query.push_back('=');
		out_query.append(encoded_pairs[i].second);
	}
	if (out_query.size() > kMaxQueryLength) {
		out_query.clear();
		out_error = "canonical query exceeds maximum length";
		return false;
	}
	return true;
}

bool CanonicalizeQueryString(std::string_view raw_query, std::string &out_query, std::string &out_error) {
	out_query.clear();
	if (raw_query.empty()) {
		return true;
	}
	if (raw_query == "?") {
		out_error = "query string must not be a bare '?'";
		return false;
	}
	if (raw_query.size() > kMaxQueryLength || !IsPrintableAsciiOnly(raw_query) ||
	    raw_query.find('#') != std::string_view::npos) {
		out_error = "query string must be printable ASCII without '#', whitespace, or controls";
		return false;
	}
	std::string_view body = (raw_query[0] == '?') ? raw_query.substr(1U) : raw_query;
	if (body.empty() || body.find('?') != std::string_view::npos) {
		out_error = "query string must not contain empty body or multiple '?' characters";
		return false;
	}

	std::vector<std::pair<std::string, std::string>> encoded_pairs;
	size_t pos = 0;
	while (true) {
		const size_t amp = body.find('&', pos);
		const std::string_view pair = (amp == std::string_view::npos) ? body.substr(pos) : body.substr(pos, amp - pos);
		const size_t eq = pair.find('=');
		if (pair.empty() || eq == std::string_view::npos || eq == 0U || eq + 1U >= pair.size()) {
			out_error = "each query parameter must be formatted as non-empty key=value";
			return false;
		}
		const std::string_view rk = pair.substr(0, eq);
		const std::string_view rv = pair.substr(eq + 1U);
		if (HasMalformedPercent(rk) || HasMalformedPercent(rv) || HasEncodedControlByte(rk) ||
		    HasEncodedControlByte(rv)) {
			out_error = "query string contains malformed or disallowed percent-encoding";
			return false;
		}
		std::string dk;
		std::string dv;
		if (!StrictPercentDecodeOnce(rk, dk, out_error) || !StrictPercentDecodeOnce(rv, dv, out_error) || dk.empty() ||
		    dv.empty() || HasControlOrC1(dk) || HasControlOrC1(dv)) {
			out_error = "query parameters contain invalid UTF-8 or control characters";
			return false;
		}
		if (!RejectCredentialPrefixInValue(rk, "Query parameter key", out_error) ||
		    !RejectCredentialPrefixInValue(dk, "Query parameter key", out_error) ||
		    !RejectCredentialPrefixInValue(rv, "Query parameter value", out_error) ||
		    !RejectCredentialPrefixInValue(dv, "Query parameter value", out_error)) {
			return false;
		}
		encoded_pairs.emplace_back(Rfc3986Encode(dk), Rfc3986Encode(dv));
		if (amp == std::string_view::npos) {
			break;
		}
		pos = amp + 1U;
	}

	std::sort(encoded_pairs.begin(), encoded_pairs.end());
	for (size_t i = 0; i < encoded_pairs.size(); ++i) {
		out_query.push_back(i == 0U ? '?' : '&');
		out_query.append(encoded_pairs[i].first);
		out_query.push_back('=');
		out_query.append(encoded_pairs[i].second);
	}
	if (out_query.size() > kMaxQueryLength) {
		out_query.clear();
		out_error = "canonical query exceeds maximum length";
		return false;
	}
	return true;
}

bool ValidateRequestPath(std::string_view path, std::string &out_error) {
	if (path.empty() || path[0] != '/') {
		out_error = "request path must start with '/'";
		return false;
	}
	if (path.size() > kMaxUrlLength) {
		out_error = "request path exceeds maximum length";
		return false;
	}
	if (!IsPrintableAsciiOnly(path) || HasControlOrC1(path)) {
		out_error = "request path must contain printable ASCII without whitespace or controls";
		return false;
	}
	if (path.find("//") != std::string_view::npos || path.find('?') != std::string_view::npos ||
	    path.find('#') != std::string_view::npos || path.find('\\') != std::string_view::npos ||
	    path.find(';') != std::string_view::npos) {
		out_error = "request path contains disallowed delimiters (duplicate '/', '?', '#', '\\', or matrix ';')";
		return false;
	}
	if (HasMalformedPercent(path) || HasEncodedForbiddenPathByte(path)) {
		out_error = "request path contains malformed or disallowed percent-encoding";
		return false;
	}

	// Segment-level multi-pass percent decoding (up to 6 passes).
	size_t pos = 0;
	while (pos <= path.size()) {
		const size_t slash = path.find('/', pos);
		const std::string_view seg =
		    (slash == std::string_view::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
		if (seg == "." || seg == "..") {
			out_error = "request path must not contain dot traversal segments";
			return false;
		}
		std::vector<std::string> seg_passes;
		bool seg_exceeded = false;
		if (!InspectMultiPassPercent(seg, seg_passes, seg_exceeded, out_error)) {
			return false;
		}
		if (seg_exceeded) {
			out_error = "request path contains excessive nested percent-encoding (>6 passes)";
			return false;
		}
		for (const std::string &dec : seg_passes) {
			if (dec == "." || dec == ".." || dec.find('/') != std::string::npos ||
			    dec.find('\\') != std::string::npos || dec.find('?') != std::string::npos ||
			    dec.find('#') != std::string::npos || dec.find(';') != std::string::npos || HasControlOrC1(dec)) {
				out_error = "request path contains disallowed percent-encoded characters";
				return false;
			}
		}
		if (slash == std::string_view::npos) {
			break;
		}
		pos = slash + 1U;
	}

	// Full-path multi-pass percent decoding (up to 6 passes).
	std::vector<std::string> full_passes;
	bool full_exceeded = false;
	if (!InspectMultiPassPercent(path, full_passes, full_exceeded, out_error)) {
		return false;
	}
	if (full_exceeded) {
		out_error = "request path contains excessive nested percent-encoding (>6 passes)";
		return false;
	}
	for (const std::string &dec_path : full_passes) {
		if (dec_path.find("//") != std::string::npos || dec_path.find('\\') != std::string::npos ||
		    dec_path.find('?') != std::string::npos || dec_path.find('#') != std::string::npos ||
		    dec_path.find(';') != std::string::npos || HasControlOrC1(dec_path) || HasDotSegment(dec_path)) {
			out_error = "request path contains disallowed percent-encoded delimiters or traversal";
			return false;
		}
	}
	if (!RejectCredentialPrefixInValue(path, "Request path", out_error)) {
		return false;
	}
	return true;
}

bool IsUnsignedRoute(std::string_view path) {
	std::string err;
	if (!ValidateRequestPath(path, err)) {
		return false;
	}
	std::vector<std::string> passes;
	bool exceeded = false;
	if (!InspectMultiPassPercent(path, passes, exceeded, err) || exceeded) {
		return false;
	}
	for (const std::string &cand : passes) {
		if (MatchesRoutePrefix(NormalizeRouteCandidate(cand), "/v1/time")) {
			return true;
		}
	}
	return false;
}

bool ValidateKeyForRoute(const KeyMetadata &meta, std::string_view path, std::string &out_error) {
	if (!ValidateRequestPath(path, out_error)) {
		return false;
	}
	std::vector<std::string> passes;
	bool exceeded = false;
	if (!InspectMultiPassPercent(path, passes, exceeded, out_error)) {
		return false;
	}
	if (exceeded) {
		out_error = "request path contains excessive nested percent-encoding (>6 passes)";
		return false;
	}
	for (const std::string &cand : passes) {
		if (!ValidateSingleRoutePass(meta, cand, out_error)) {
			return false;
		}
	}
	return true;
}

bool SignRequest(std::string_view method, std::string_view path, std::string_view query, std::string_view body,
                 int64_t timestamp, std::string_view api_key, std::string_view api_secret, SignedHeaders &out_headers,
                 std::string &out_error) {
	out_headers = {};

	KeyMetadata meta{};
	if (!ValidateCredentials(api_key, api_secret, meta, out_error)) {
		return false;
	}
	if (timestamp <= 0 || timestamp > kMaxUnixTimestamp) {
		out_error = "timestamp must be a positive Unix epoch in seconds (1..999999999999)";
		return false;
	}
	if (method.empty() || method.size() > kMaxMethodLength) {
		out_error = "HTTP method must be a non-empty ASCII token (1-32 letters)";
		return false;
	}
	std::string upper_method;
	upper_method.resize(method.size());
	for (size_t i = 0; i < method.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(method[i]);
		if (c >= 'a' && c <= 'z') {
			upper_method[i] = static_cast<char>(c - ('a' - 'A'));
		} else if (c >= 'A' && c <= 'Z') {
			upper_method[i] = static_cast<char>(c);
		} else {
			out_error = "HTTP method must contain ASCII letters only";
			return false;
		}
	}

	if (!ValidateKeyForRoute(meta, path, out_error)) {
		return false;
	}

	std::string canonical_query;
	if (!query.empty()) {
		if (query[0] != '?' || query.size() == 1U) {
			out_error = "non-empty query must start with '?' and include at least one parameter";
			return false;
		}
		if (!CanonicalizeQueryString(query, canonical_query, out_error)) {
			return false;
		}
	}

	if (!RejectActiveSecretInComponent(path, api_secret, "Request path", out_error)) {
		return false;
	}
	if (!RejectActiveSecretInComponent(canonical_query, api_secret, "Query string", out_error)) {
		return false;
	}
	if (!body.empty() && !IsValidUtf8(body)) {
		out_error = "request body must be valid UTF-8";
		return false;
	}

	const std::string ts_str = std::to_string(timestamp);
	const std::string body_hash = body.empty() ? std::string() : Sha256HexLower(body);

	HmacSha256 mac(api_secret);
	mac.Update(ts_str);
	mac.Update("\n");
	mac.Update(upper_method);
	mac.Update("\n");
	mac.Update(path);
	mac.Update("\n");
	mac.Update(canonical_query);
	mac.Update("\n");
	mac.Update(body_hash);
	auto digest = mac.Finalize();

	const std::string sig_b64 = Base64Encode(digest.data(), digest.size());
	SecureZero(digest.data(), digest.size());

	out_headers.request_timestamp = ts_str;
	out_headers.signature = sig_b64;
	out_headers.body_sha256 = body_hash;
	out_headers.authorization.reserve(12U + api_key.size() + 1U + sig_b64.size());
	out_headers.authorization.append("HMAC-SHA256 ");
	out_headers.authorization.append(api_key.data(), api_key.size());
	out_headers.authorization.push_back(':');
	out_headers.authorization.append(sig_b64);
	return true;
}

// ---------------------------------------------------------------------------
// Webhook Verification & RFC 9110 Header Extraction
// ---------------------------------------------------------------------------

bool IsValidRfc9110HeaderName(std::string_view name) {
	if (name.empty() || name.size() > 256U) {
		return false;
	}
	for (char c : name) {
		const uint8_t b = static_cast<uint8_t>(c);
		const bool ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || c == '!' ||
		                c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' ||
		                c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
		if (!ok) {
			return false;
		}
	}
	return true;
}

bool ExtractWebhookSignatureHeader(const std::vector<HttpHeader> &headers, std::string &out_signature,
                                   std::string &out_error) {
	out_signature.clear();
	size_t found_count = 0;
	bool alias_present = false;
	std::string_view candidate;

	for (const HttpHeader &h : headers) {
		if (!IsValidRfc9110HeaderName(h.name)) {
			out_error = "malformed RFC 9110 header name";
			return false;
		}
		const std::string lower = ToLowerAsciiString(h.name);
		// Reject unauthorized Paymos alias headers without hardcoding alias strings.
		if (lower.size() > 9U && lower.compare(0, 9U, "x-paymos-") == 0) {
			const bool ends_sig = lower.size() >= 9U && lower.compare(lower.size() - 9U, 9U, "signature") == 0;
			const bool ends_wh = lower.size() >= 7U && lower.compare(lower.size() - 7U, 7U, "webhook") == 0;
			if (ends_sig || ends_wh) {
				alias_present = true;
				continue;
			}
		}
		if (lower == "x-webhook-signature") {
			++found_count;
			candidate = h.value;
		}
	}

	if (found_count > 1U) {
		out_error = "duplicate X-Webhook-Signature header";
		return false;
	}
	if (alias_present) {
		out_error = "unauthorized Paymos signature alias header rejected";
		return false;
	}
	if (found_count == 0U || candidate.empty()) {
		out_error = "missing X-Webhook-Signature header";
		return false;
	}
	out_signature.assign(candidate.data(), candidate.size());
	return true;
}

WebhookVerifyResult VerifyWebhookDetailed(std::string_view raw_body, std::string_view signature_header,
                                          std::string_view secret, const WebhookVerifyOptions &options) {
	WebhookVerifyResult fail{};
	fail.valid = false;
	fail.timestamp = 0;
	fail.error = std::string(kUniformWebhookError);

	if (raw_body.size() > kMaxWebhookPayloadBytes) {
		return fail;
	}
	if (signature_header.empty() || signature_header.size() > kMaxWebhookHeaderBytes) {
		return fail;
	}
	if (options.now_timestamp <= 0 || options.now_timestamp > kMaxUnixTimestamp) {
		return fail;
	}
	if (options.tolerance_seconds < kMinWebhookToleranceSeconds ||
	    options.tolerance_seconds > kMaxWebhookToleranceSeconds) {
		return fail;
	}
	const int64_t effective_future_skew =
	    options.max_future_skew_seconds.has_value() ? *options.max_future_skew_seconds : options.tolerance_seconds;
	if (effective_future_skew < kMinWebhookToleranceSeconds || effective_future_skew > kMaxWebhookToleranceSeconds) {
		return fail;
	}

	// Reject any control char, space, or non-ASCII byte anywhere in the header.
	if (!IsPrintableAsciiOnly(signature_header)) {
		return fail;
	}

	bool has_t = false;
	int64_t t_val = 0;
	std::string_view t_str;
	std::vector<std::array<uint8_t, kSha256DigestSize>> v1_candidates;
	v1_candidates.reserve(2U);

	size_t pos = 0;
	size_t segments = 0;
	while (true) {
		const size_t comma = signature_header.find(',', pos);
		const std::string_view part = (comma == std::string_view::npos)
		                                  ? signature_header.substr(pos)
		                                  : signature_header.substr(pos, comma - pos);
		if (part.empty() || ++segments > kMaxWebhookSegments) {
			return fail;
		}
		const size_t eq = part.find('=');
		if (eq == std::string_view::npos || eq == 0U || eq + 1U >= part.size()) {
			return fail;
		}
		const std::string_view key = part.substr(0, eq);
		const std::string_view val = part.substr(eq + 1U);
		if (val.find('=') != std::string_view::npos) {
			return fail;
		}

		if (key == "t") {
			if (has_t || val.size() > 12U || !ParsePositiveInt64Strict(val, kMaxUnixTimestamp, t_val)) {
				return fail;
			}
			has_t = true;
			t_str = val;
		} else if (key == "v1") {
			if (v1_candidates.size() >= kMaxWebhookSignatures) {
				return fail;
			}
			std::array<uint8_t, kSha256DigestSize> decoded{};
			if (!DecodeLowerHex32(val, decoded)) {
				return fail;
			}
			v1_candidates.push_back(decoded);
		} else {
			return fail;
		}

		if (comma == std::string_view::npos) {
			break;
		}
		pos = comma + 1U;
	}

	if (!has_t || v1_candidates.empty()) {
		return fail;
	}

	// Overflow-safe replay window check (allows tolerance_seconds == 0).
	bool skew_ok = false;
	if (options.now_timestamp >= t_val) {
		const uint64_t age = static_cast<uint64_t>(options.now_timestamp) - static_cast<uint64_t>(t_val);
		skew_ok = (age <= static_cast<uint64_t>(options.tolerance_seconds));
	} else {
		const uint64_t future_skew = static_cast<uint64_t>(t_val) - static_cast<uint64_t>(options.now_timestamp);
		skew_ok = (future_skew <= static_cast<uint64_t>(effective_future_skew));
	}
	if (!skew_ok) {
		return fail;
	}

	// Check secret validity without early-returning (eliminates secret-presence timing oracle).
	std::string secret_err;
	const bool primary_secret_valid = ValidateWebhookSecret(secret, secret_err);
	const bool has_prev = !options.previous_secret.empty();
	const bool prev_secret_valid = !has_prev || ValidateWebhookSecret(options.previous_secret, secret_err);
	const bool secrets_valid = primary_secret_valid && prev_secret_valid;

	// Branchless constant-time evaluation across ALL (secret, v1) pairs without short-circuiting.
	static constexpr std::string_view kDummyWebhookKey = "whsec_00000000000000000000000000000000";
	uint8_t matched = 0U;
	auto check_secret = [&](std::string_view s, bool key_valid) {
		const std::string_view effective_key = key_valid ? s : kDummyWebhookKey;
		HmacSha256 mac(effective_key);
		mac.Update(t_str);
		mac.Update(".");
		mac.Update(raw_body);
		auto expected = mac.Finalize();
		const uint8_t valid_mask = key_valid ? 1U : 0U;
		for (const auto &candidate : v1_candidates) {
			const uint8_t eq = ConstantTimeEqualByteMask(expected.data(), candidate.data(), expected.size());
			matched = static_cast<uint8_t>(matched | static_cast<uint8_t>(eq & valid_mask));
		}
		SecureZero(expected.data(), expected.size());
	};

	check_secret(secret, primary_secret_valid);
	if (has_prev) {
		check_secret(options.previous_secret, prev_secret_valid);
	}

	if (!secrets_valid || matched == 0U) {
		return fail;
	}

	WebhookVerifyResult ok{};
	ok.valid = true;
	ok.timestamp = t_val;
	return ok;
}

bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                   const WebhookVerifyOptions &options) {
	return VerifyWebhookDetailed(raw_body, signature_header, secret, options).valid;
}

bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                   int64_t now_timestamp, std::string_view previous_secret) {
	WebhookVerifyOptions opts{};
	opts.now_timestamp = now_timestamp;
	opts.previous_secret = previous_secret;
	return VerifyWebhookDetailed(raw_body, signature_header, secret, opts).valid;
}

WebhookVerifyResult VerifyWebhookHeaders(std::string_view raw_body, const std::vector<HttpHeader> &headers,
                                         std::string_view secret, const WebhookVerifyOptions &options) {
	std::string sig_header;
	std::string extract_err;
	if (!ExtractWebhookSignatureHeader(headers, sig_header, extract_err)) {
		WebhookVerifyResult fail{};
		fail.valid = false;
		fail.timestamp = 0;
		fail.error = std::string(kUniformWebhookError);
		return fail;
	}
	return VerifyWebhookDetailed(raw_body, sig_header, secret, options);
}

bool SignWebhookHeader(std::string_view secret, int64_t timestamp, std::string_view raw_body, std::string &out_header,
                       std::string &out_error, std::string_view secondary_secret) {
	out_header.clear();
	if (!ValidateWebhookSecret(secret, out_error)) {
		return false;
	}
	if (!secondary_secret.empty() && !ValidateWebhookSecret(secondary_secret, out_error)) {
		return false;
	}
	if (timestamp <= 0 || timestamp > kMaxUnixTimestamp) {
		out_error = "webhook timestamp must be a positive Unix epoch in seconds";
		return false;
	}
	if (raw_body.size() > kMaxWebhookPayloadBytes) {
		out_error = "webhook payload exceeds maximum 1 MiB size limit";
		return false;
	}

	const std::string ts_str = std::to_string(timestamp);
	auto sign_one = [&](std::string_view sec) -> std::string {
		HmacSha256 mac(sec);
		mac.Update(ts_str);
		mac.Update(".");
		mac.Update(raw_body);
		auto digest = mac.Finalize();
		const std::string hex = BytesToHexLower(digest.data(), digest.size());
		SecureZero(digest.data(), digest.size());
		return hex;
	};

	const std::string primary_hex = sign_one(secret);
	out_header.reserve(2U + ts_str.size() + 4U + primary_hex.size() + (secondary_secret.empty() ? 0U : 68U));
	out_header.append("t=");
	out_header.append(ts_str);
	out_header.append(",v1=");
	out_header.append(primary_hex);
	if (!secondary_secret.empty()) {
		out_header.append(",v1=");
		out_header.append(sign_one(secondary_secret));
	}
	return true;
}

// ---------------------------------------------------------------------------
// Canonical Domain Catalog
// ---------------------------------------------------------------------------

std::optional<InvoiceStatus> ParseInvoiceStatus(std::string_view status) {
	if (status == "awaiting_client") {
		return InvoiceStatus::AwaitingClient;
	}
	if (status == "awaiting_payment") {
		return InvoiceStatus::AwaitingPayment;
	}
	if (status == "confirming") {
		return InvoiceStatus::Confirming;
	}
	if (status == "underpaid_waiting") {
		return InvoiceStatus::UnderpaidWaiting;
	}
	if (status == "paid") {
		return InvoiceStatus::Paid;
	}
	if (status == "paid_over") {
		return InvoiceStatus::PaidOver;
	}
	if (status == "underpaid") {
		return InvoiceStatus::Underpaid;
	}
	if (status == "expired") {
		return InvoiceStatus::Expired;
	}
	if (status == "cancelled") {
		return InvoiceStatus::Cancelled;
	}
	return std::nullopt;
}

std::string_view ToString(InvoiceStatus status) {
	switch (status) {
	case InvoiceStatus::AwaitingClient:
		return "awaiting_client";
	case InvoiceStatus::AwaitingPayment:
		return "awaiting_payment";
	case InvoiceStatus::Confirming:
		return "confirming";
	case InvoiceStatus::UnderpaidWaiting:
		return "underpaid_waiting";
	case InvoiceStatus::Paid:
		return "paid";
	case InvoiceStatus::PaidOver:
		return "paid_over";
	case InvoiceStatus::Underpaid:
		return "underpaid";
	case InvoiceStatus::Expired:
		return "expired";
	case InvoiceStatus::Cancelled:
		return "cancelled";
	}
	return "";
}

bool IsValidInvoiceStatus(std::string_view status) {
	return ParseInvoiceStatus(status).has_value();
}

bool IsFinalInvoiceStatus(InvoiceStatus status) {
	switch (status) {
	case InvoiceStatus::Paid:
	case InvoiceStatus::PaidOver:
	case InvoiceStatus::Underpaid:
	case InvoiceStatus::Expired:
	case InvoiceStatus::Cancelled:
		return true;
	case InvoiceStatus::AwaitingClient:
	case InvoiceStatus::AwaitingPayment:
	case InvoiceStatus::Confirming:
	case InvoiceStatus::UnderpaidWaiting:
		return false;
	}
	return false;
}

bool IsPaidInvoiceStatus(InvoiceStatus status) {
	return status == InvoiceStatus::Paid || status == InvoiceStatus::PaidOver;
}

bool IsKnownWebhookEvent(std::string_view event_type) {
	for (std::string_view ev : kWebhookEvents) {
		if (ev == event_type) {
			return true;
		}
	}
	return false;
}

bool IsStablecoin(std::string_view asset) {
	char buf[8];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(asset, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "USDT" || norm == "USDC" || norm == "USD1" || norm == "DAI";
}

bool IsGoldBackedAsset(std::string_view asset) {
	char buf[8];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(asset, buf, sizeof(buf), len)) {
		return false;
	}
	return std::string_view(buf, len) == "XAUT";
}

bool IsSupportedAsset(std::string_view asset) {
	return IsStablecoin(asset) || IsGoldBackedAsset(asset);
}

std::optional<AssetCategory> AssetCategoryOf(std::string_view asset) {
	if (IsStablecoin(asset)) {
		return AssetCategory::Stablecoin;
	}
	if (IsGoldBackedAsset(asset)) {
		return AssetCategory::GoldBacked;
	}
	return std::nullopt;
}

std::optional<int32_t> AssetDecimals(std::string_view asset) {
	if (IsStablecoin(asset)) {
		return 2;
	}
	if (IsGoldBackedAsset(asset)) {
		return 6;
	}
	return std::nullopt;
}

bool IsWithdrawalNetwork(std::string_view network) {
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "TRC20" || norm == "ERC20" || norm == "BEP20" || norm == "POLYGON" || norm == "ARBITRUM" ||
	       norm == "OPTIMISM" || norm == "BASE" || norm == "TON" || norm == "AVAX" || norm == "SOL" ||
	       norm == "PLASMA";
}

bool IsPaymentChannelNetwork(std::string_view network) {
	return IsWithdrawalNetwork(network);
}

bool IsDepositOnlyNetwork(std::string_view network) {
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "NEAR" || norm == "SUI";
}

bool IsDepositNetwork(std::string_view network) {
	return IsWithdrawalNetwork(network) || IsDepositOnlyNetwork(network);
}

std::optional<int32_t> FiatMinorUnits(std::string_view currency) {
	char buf[4];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(currency, buf, 3U, len) || len != 3U) {
		return std::nullopt;
	}
	for (size_t i = 0; i < 3U; ++i) {
		if (buf[i] < 'A' || buf[i] > 'Z') {
			return std::nullopt;
		}
	}
	const std::string_view norm(buf, 3U);
	if (norm == "JPY" || norm == "KRW" || norm == "VND" || norm == "CLP") {
		return 0;
	}
	if (norm == "BHD" || norm == "KWD") {
		return 3;
	}
	static constexpr std::array<std::string_view, 39> kTwoDecimalFiat = {{
	    "AED", "ARS", "AUD", "BDT", "BMD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP",
	    "GEL", "HKD", "HUF", "IDR", "ILS", "INR", "LKR", "MMK", "MXN", "MYR", "NGN", "NOK", "NZD",
	    "PHP", "PKR", "PLN", "RUB", "SAR", "SEK", "SGD", "THB", "TRY", "TWD", "UAH", "USD", "ZAR",
	}};
	if (std::binary_search(kTwoDecimalFiat.begin(), kTwoDecimalFiat.end(), norm)) {
		return 2;
	}
	return std::nullopt;
}

bool IsSupportedFiatCurrency(std::string_view currency) {
	return FiatMinorUnits(currency).has_value();
}

std::optional<int32_t> CurrencyDecimals(std::string_view currency) {
	if (const auto fiat = FiatMinorUnits(currency); fiat.has_value()) {
		return fiat;
	}
	return AssetDecimals(currency);
}

bool ValidateAmount(std::string_view amount, std::string_view currency, std::string &out_error) {
	const auto decimals = CurrencyDecimals(currency);
	if (!decimals.has_value()) {
		out_error = "unsupported currency";
		return false;
	}
	return ValidateDecimalStringStrict(amount, 20U, static_cast<size_t>(*decimals), false, out_error);
}

bool ValidateWithdrawalAmount(std::string_view amount, std::string &out_error) {
	return ValidateDecimalStringStrict(amount, 20U, 18U, false, out_error);
}

// ---------------------------------------------------------------------------
// Hosted Checkout URL Builder & Strict Validator
// ---------------------------------------------------------------------------

bool IsValidResourceId(std::string_view id) {
	if (id.empty() || id.size() > kMaxResourceIdLength) {
		return false;
	}
	for (char ch : id) {
		const bool valid =
		    (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
		if (!valid) {
			return false;
		}
	}
	if (ContainsAnchoredKeyPrefix(id) || RedactSecrets(id) != id) {
		return false;
	}
	return true;
}

bool ValidateInvoiceId(std::string_view invoice_id, std::string &out_error) {
	if (!IsValidResourceId(invoice_id)) {
		out_error = "invoice_id must match ^[A-Za-z0-9_-]{1,128}$ without embedded credential prefixes";
		return false;
	}
	return true;
}

bool ValidateProjectId(std::string_view project_id, std::string &out_error) {
	if (project_id.size() <= 4U || project_id.size() > kMaxResourceIdLength ||
	    project_id.compare(0, 4U, "prj_") != 0 || !IsValidResourceId(project_id)) {
		out_error = "project_id must match prj_<1..124 ASCII letters, digits, '_', or '-'> without credentials";
		return false;
	}
	return true;
}

bool BuildCheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error, bool short_url) {
	out_url.clear();
	if (!ValidateInvoiceId(invoice_id, out_error)) {
		return false;
	}
	const std::string_view prefix =
	    short_url ? std::string_view("https://pay.paymos.io/i/") : std::string_view("https://checkout.paymos.io/invoice/");
	out_url.reserve(prefix.size() + invoice_id.size());
	out_url.append(prefix.data(), prefix.size());
	out_url.append(invoice_id.data(), invoice_id.size());
	return true;
}

bool ValidateCheckoutUrl(std::string_view url, std::string &out_error) {
	if (url.empty()) {
		out_error = "checkout URL is required";
		return false;
	}
	if (url.size() > kMaxUrlLength) {
		out_error = "checkout URL exceeds maximum length";
		return false;
	}
	if (!IsPrintableAsciiOnly(url) || HasControlOrC1(url)) {
		out_error = "checkout URL must be printable ASCII without whitespace or controls";
		return false;
	}

	// Strictly require exact lowercase scheme + allowlisted host + canonical path prefix.
	static constexpr std::string_view kCheckoutPrefix = "https://checkout.paymos.io/invoice/";
	static constexpr std::string_view kShortPrefix = "https://pay.paymos.io/i/";

	std::string_view id;
	if (url.size() > kCheckoutPrefix.size() && url.compare(0, kCheckoutPrefix.size(), kCheckoutPrefix) == 0) {
		id = url.substr(kCheckoutPrefix.size());
	} else if (url.size() > kShortPrefix.size() && url.compare(0, kShortPrefix.size(), kShortPrefix) == 0) {
		id = url.substr(kShortPrefix.size());
	} else {
		out_error =
		    "checkout URL must strictly match lowercase https://checkout.paymos.io/invoice/{id} or "
		    "https://pay.paymos.io/i/{id}";
		return false;
	}

	if (!ValidateInvoiceId(id, out_error)) {
		return false;
	}
	return true;
}

bool IsValidCheckoutUrl(std::string_view url) {
	std::string ignored;
	return ValidateCheckoutUrl(url, ignored);
}

std::optional<std::string_view> ExtractCheckoutInvoiceId(std::string_view url) {
	std::string ignored;
	if (!ValidateCheckoutUrl(url, ignored)) {
		return std::nullopt;
	}
	const size_t last_slash = url.rfind('/');
	if (last_slash == std::string_view::npos || last_slash + 1U >= url.size()) {
		return std::nullopt;
	}
	return url.substr(last_slash + 1U);
}

// ---------------------------------------------------------------------------
// Safe JSON Escaping & Wire Payload Builders
// ---------------------------------------------------------------------------

std::string EscapeJsonString(std::string_view input) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(input.size() + 2U);
	out.push_back('"');

	const size_t n = input.size();
	size_t i = 0;
	while (i < n) {
		const uint8_t b = static_cast<uint8_t>(input[i]);
		if (b <= 0x7FU) {
			switch (b) {
			case '"':
				out.append("\\\"");
				break;
			case '\\':
				out.append("\\\\");
				break;
			case '\b':
				out.append("\\b");
				break;
			case '\f':
				out.append("\\f");
				break;
			case '\n':
				out.append("\\n");
				break;
			case '\r':
				out.append("\\r");
				break;
			case '\t':
				out.append("\\t");
				break;
			case 0x7FU:
				out.append("\\u007f");
				break;
			default:
				if (b < 0x20U) {
					out.append("\\u00");
					out.push_back(kHex[(b >> 4U) & 0x0FU]);
					out.push_back(kHex[b & 0x0FU]);
				} else {
					out.push_back(static_cast<char>(b));
				}
				break;
			}
			++i;
			continue;
		}

		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(input, i, cp, seq_len)) {
			out.append("\\ufffd");
			++i;
			continue;
		}
		if (cp == 0x2028U) {
			out.append("\\u2028");
		} else if (cp == 0x2029U) {
			out.append("\\u2029");
		} else {
			out.append(input.data() + i, seq_len);
		}
		i += seq_len;
	}
	out.push_back('"');
	return out;
}

bool BuildCreateInvoiceJson(const CreateInvoiceRequest &request, std::string &out_json, std::string &out_error) {
	out_json.clear();

	std::string_view trimmed_proj;
	if (!RequireNoControlAndTrim(request.project_id, "project_id", trimmed_proj, out_error) ||
	    !ValidateProjectId(trimmed_proj, out_error)) {
		return false;
	}

	std::string_view trimmed_curr;
	if (!RequireNoControlAndTrim(request.currency, "currency", trimmed_curr, out_error)) {
		return false;
	}
	if (!CurrencyDecimals(trimmed_curr).has_value()) {
		out_error = "unsupported invoice currency";
		return false;
	}
	std::string canonical_currency;
	canonical_currency.reserve(trimmed_curr.size());
	for (char c : trimmed_curr) {
		canonical_currency.push_back(AsciiToUpper(c));
	}

	if (!ValidateAmount(request.amount, canonical_currency, out_error)) {
		return false;
	}

	std::string clean_order_id;
	if (!ValidateExternalIdCommon(request.external_order_id, kMaxInvoiceOrderIdUtf16, "external_order_id",
	                              clean_order_id, out_error)) {
		return false;
	}

	std::string canonical_network;
	if (!request.network.empty()) {
		if (!IsValidUtf8(request.network) || HasControlOrC1(request.network)) {
			out_error = "network must be valid UTF-8 without control characters";
			return false;
		}
		const std::string_view trimmed_net = TrimAsciiSpaces(request.network);
		if (!trimmed_net.empty()) {
			if (!IsSupportedAsset(canonical_currency)) {
				out_error = "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies";
				return false;
			}
			if (!IsDepositNetwork(trimmed_net)) {
				out_error = "network must be one of the 13 supported Paymos deposit networks";
				return false;
			}
			canonical_network.reserve(trimmed_net.size());
			for (char c : trimmed_net) {
				canonical_network.push_back(AsciiToUpper(c));
			}
		}
	}

	if (request.customer_fee_percent.has_value()) {
		if (*request.customer_fee_percent < 0 || *request.customer_fee_percent > 100) {
			out_error = "customer_fee_percent must be an integer between 0 and 100";
			return false;
		}
	}

	std::string clean_client_id;
	if (!request.client_id.empty()) {
		if (!IsValidUtf8(request.client_id) || HasControlOrC1(request.client_id)) {
			out_error = "client_id must be valid UTF-8 without control characters";
			return false;
		}
		const std::string_view trimmed_client = TrimAsciiSpaces(request.client_id);
		if (!trimmed_client.empty()) {
			size_t scalars = 0;
			size_t utf16_units = 0;
			if (!CountUtf8Metrics(trimmed_client, scalars, utf16_units) || utf16_units > kMaxClientIdUtf16) {
				out_error = "client_id exceeds maximum of 200 UTF-16 code units";
				return false;
			}
			clean_client_id.assign(trimmed_client.data(), trimmed_client.size());
		}
	}

	if (request.products.size() > kMaxProductsPerInvoice) {
		out_error = "products exceeds maximum of 50 items";
		return false;
	}
	for (const InvoiceProductItem &item : request.products) {
		if (!IsValidUtf8(item.title) || HasControlOrC1(item.title)) {
			out_error = "product title must be valid UTF-8 without control characters";
			return false;
		}
		const std::string_view trimmed_title = TrimAsciiSpaces(item.title);
		size_t title_scalars = 0;
		size_t title_utf16 = 0;
		if (trimmed_title.empty() || !CountUtf8Metrics(trimmed_title, title_scalars, title_utf16) ||
		    title_scalars > kMaxProductTitleScalars) {
			out_error = "product title must be 1..200 Unicode scalars";
			return false;
		}
		if (!item.description.empty()) {
			if (!IsValidUtf8(item.description) || HasControlOrC1(item.description)) {
				out_error = "product description must be valid UTF-8 without control characters";
				return false;
			}
			size_t desc_scalars = 0;
			size_t desc_utf16 = 0;
			if (!CountUtf8Metrics(item.description, desc_scalars, desc_utf16) ||
			    desc_scalars > kMaxProductDescriptionScalars) {
				out_error = "product description exceeds maximum of 2000 Unicode scalars";
				return false;
			}
		}
		if (item.quantity <= 0) {
			out_error = "product quantity must be a positive integer";
			return false;
		}
		std::string unit_err;
		if (!ValidateDecimalStringStrict(item.unit_amount, 20U, 18U, true, unit_err)) {
			out_error = "product unit_amount is invalid: " + unit_err;
			return false;
		}
	}

	out_json.reserve(192U + request.products.size() * 96U);
	out_json.push_back('{');
	out_json.append("\"project_id\":");
	out_json.append(EscapeJsonString(trimmed_proj));
	out_json.append(",\"amount\":");
	out_json.append(EscapeJsonString(request.amount));
	out_json.append(",\"currency\":");
	out_json.append(EscapeJsonString(canonical_currency));
	out_json.append(",\"external_order_id\":");
	out_json.append(EscapeJsonString(clean_order_id));

	if (!canonical_network.empty()) {
		out_json.append(",\"network\":");
		out_json.append(EscapeJsonString(canonical_network));
	}
	if (request.customer_fee_percent.has_value()) {
		out_json.append(",\"customer_fee_percent\":");
		out_json.append(std::to_string(*request.customer_fee_percent));
	}
	if (!clean_client_id.empty()) {
		out_json.append(",\"client_id\":");
		out_json.append(EscapeJsonString(clean_client_id));
	}
	if (!request.products.empty()) {
		out_json.append(",\"products\":[");
		for (size_t i = 0; i < request.products.size(); ++i) {
			if (i > 0U) {
				out_json.push_back(',');
			}
			const InvoiceProductItem &item = request.products[i];
			out_json.append("{\"title\":");
			out_json.append(EscapeJsonString(TrimAsciiSpaces(item.title)));
			if (!item.description.empty()) {
				out_json.append(",\"description\":");
				out_json.append(EscapeJsonString(item.description));
			}
			out_json.append(",\"quantity\":");
			out_json.append(std::to_string(item.quantity));
			out_json.append(",\"unit_amount\":");
			out_json.append(EscapeJsonString(item.unit_amount));
			out_json.push_back('}');
		}
		out_json.push_back(']');
	}
	out_json.push_back('}');
	return true;
}

bool BuildCancelInvoiceJson(std::string_view reason, std::string &out_json, std::string &out_error) {
	out_json.clear();
	if (reason.empty() || !IsValidUtf8(reason) || HasControlOrC1(reason)) {
		out_error = "reason is required and must be valid UTF-8 without control characters";
		return false;
	}
	const std::string_view trimmed = TrimAsciiSpaces(reason);
	size_t scalars = 0;
	size_t utf16 = 0;
	if (trimmed.empty() || !CountUtf8Metrics(trimmed, scalars, utf16) || scalars > kMaxCancelReasonScalars) {
		out_error = "reason must be 1..500 Unicode codepoints";
		return false;
	}
	out_json.reserve(trimmed.size() + 16U);
	out_json.append("{\"reason\":");
	out_json.append(EscapeJsonString(trimmed));
	out_json.push_back('}');
	return true;
}

bool BuildConfirmPaymentJson(std::string_view network, std::string_view currency, std::string &out_json,
                             std::string &out_error) {
	out_json.clear();
	std::string_view trimmed_curr;
	if (!RequireNoControlAndTrim(currency, "currency", trimmed_curr, out_error)) {
		return false;
	}
	if (!IsSupportedAsset(trimmed_curr)) {
		out_error = "confirm-payment currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or XAUT";
		return false;
	}
	std::string_view trimmed_net;
	if (!RequireNoControlAndTrim(network, "network", trimmed_net, out_error)) {
		return false;
	}
	if (!IsDepositNetwork(trimmed_net)) {
		out_error = "confirm-payment network must be one of the 13 supported deposit networks";
		return false;
	}
	std::string upper_net(trimmed_net);
	for (char &c : upper_net) {
		c = AsciiToUpper(c);
	}
	std::string upper_curr(trimmed_curr);
	for (char &c : upper_curr) {
		c = AsciiToUpper(c);
	}
	out_json.append("{\"network\":");
	out_json.append(EscapeJsonString(upper_net));
	out_json.append(",\"currency\":");
	out_json.append(EscapeJsonString(upper_curr));
	out_json.push_back('}');
	return true;
}

bool BuildCreatePaymentChannelJson(const CreatePaymentChannelRequest &request, std::string &out_json,
                                   std::string &out_error) {
	out_json.clear();
	std::string_view trimmed_proj;
	if (!RequireNoControlAndTrim(request.project_id, "project_id", trimmed_proj, out_error) ||
	    !ValidateProjectId(trimmed_proj, out_error)) {
		return false;
	}
	std::string clean_ext;
	if (!ValidateExternalIdCommon(request.external_id, kMaxPaymentChannelExtIdUtf16, "external_id", clean_ext,
	                              out_error)) {
		return false;
	}
	out_json.reserve(trimmed_proj.size() + clean_ext.size() + 40U);
	out_json.append("{\"project_id\":");
	out_json.append(EscapeJsonString(trimmed_proj));
	out_json.append(",\"external_id\":");
	out_json.append(EscapeJsonString(clean_ext));
	out_json.push_back('}');
	return true;
}

bool BuildCreateRefundJson(const CreateRefundRequest &request, std::string &out_json, std::string &out_error) {
	out_json.clear();
	std::string_view trimmed_inv;
	if (!RequireNoControlAndTrim(request.invoice_id, "invoice_id", trimmed_inv, out_error)) {
		return false;
	}
	if (trimmed_inv.size() <= 4U || trimmed_inv.compare(0, 4U, "inv_") != 0 || !ValidateInvoiceId(trimmed_inv, out_error)) {
		out_error = "invoice_id must start with 'inv_' followed by 1..124 identifier characters";
		return false;
	}
	if (request.mode != "full" && request.mode != "overpayment") {
		out_error = "mode must be 'full' or 'overpayment'";
		return false;
	}
	std::string clean_order_id;
	if (!ValidateExternalIdCommon(request.external_order_id, kMaxRefundOrderIdUtf16, "external_order_id",
	                              clean_order_id, out_error)) {
		return false;
	}
	out_json.reserve(trimmed_inv.size() + request.mode.size() + clean_order_id.size() + 64U);
	out_json.append("{\"invoice_id\":");
	out_json.append(EscapeJsonString(trimmed_inv));
	out_json.append(",\"mode\":");
	out_json.append(EscapeJsonString(request.mode));
	out_json.append(",\"external_order_id\":");
	out_json.append(EscapeJsonString(clean_order_id));
	out_json.push_back('}');
	return true;
}

bool BuildCreateWithdrawalJson(const CreateWithdrawalRequest &request, std::string &out_json, std::string &out_error) {
	out_json.clear();
	std::string_view trimmed_curr;
	if (!RequireNoControlAndTrim(request.currency, "currency", trimmed_curr, out_error)) {
		return false;
	}
	if (!IsSupportedAsset(trimmed_curr)) {
		out_error = "withdrawal currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or XAUT";
		return false;
	}
	std::string_view trimmed_net;
	if (!RequireNoControlAndTrim(request.network, "network", trimmed_net, out_error)) {
		return false;
	}
	if (IsDepositOnlyNetwork(trimmed_net)) {
		out_error = "deposit-only networks (NEAR, SUI) cannot be used for withdrawals";
		return false;
	}
	if (!IsWithdrawalNetwork(trimmed_net)) {
		out_error = "withdrawal network must be one of the 11 supported Paymos withdrawal networks";
		return false;
	}
	if (!ValidateWithdrawalAmount(request.amount, out_error)) {
		return false;
	}
	std::string_view trimmed_addr;
	if (!RequireNoControlAndTrim(request.destination_address, "destination_address", trimmed_addr, out_error)) {
		return false;
	}
	if (trimmed_addr.size() > kMaxDestinationAddressBytes || HasWhitespaceOrControl(trimmed_addr)) {
		out_error = "destination_address must be 1..256 non-whitespace characters without controls";
		return false;
	}
	std::string clean_order_id;
	if (!ValidateExternalIdCommon(request.external_order_id, kMaxWithdrawalOrderIdUtf16, "external_order_id",
	                              clean_order_id, out_error)) {
		return false;
	}

	std::string upper_curr(trimmed_curr);
	for (char &c : upper_curr) {
		c = AsciiToUpper(c);
	}
	std::string upper_net(trimmed_net);
	for (char &c : upper_net) {
		c = AsciiToUpper(c);
	}

	out_json.reserve(128U + request.amount.size() + trimmed_addr.size() + clean_order_id.size());
	out_json.append("{\"amount\":");
	out_json.append(EscapeJsonString(request.amount));
	out_json.append(",\"currency\":");
	out_json.append(EscapeJsonString(upper_curr));
	out_json.append(",\"network\":");
	out_json.append(EscapeJsonString(upper_net));
	out_json.append(",\"destination_address\":");
	out_json.append(EscapeJsonString(trimmed_addr));
	out_json.append(",\"external_order_id\":");
	out_json.append(EscapeJsonString(clean_order_id));
	out_json.push_back('}');
	return true;
}

// ---------------------------------------------------------------------------
// Strictly Linear O(N) Fail-Closed Secret Redactor & Log Hygiene
// ---------------------------------------------------------------------------

std::string ScrubControlChars(std::string_view s) {
	if (s.empty()) {
		return "";
	}
	std::string out;
	out.reserve(s.size());
	const size_t n = s.size();
	size_t i = 0;
	while (i < n) {
		const uint8_t b = static_cast<uint8_t>(s[i]);
		// Strip ANSI CSI / OSC / 2-byte ESC sequences.
		if (b == 0x1BU) {
			if (i + 1U < n && s[i + 1U] == '[') {
				size_t j = i + 2U;
				while (j < n && static_cast<uint8_t>(s[j]) >= 0x30U && static_cast<uint8_t>(s[j]) <= 0x3FU) {
					++j;
				}
				while (j < n && static_cast<uint8_t>(s[j]) >= 0x20U && static_cast<uint8_t>(s[j]) <= 0x2FU) {
					++j;
				}
				if (j < n && static_cast<uint8_t>(s[j]) >= 0x40U && static_cast<uint8_t>(s[j]) <= 0x7EU) {
					++j;
				}
				i = j;
				continue;
			}
			if (i + 1U < n && s[i + 1U] == ']') {
				size_t j = i + 2U;
				while (j < n) {
					if (static_cast<uint8_t>(s[j]) == 0x07U) {
						++j;
						break;
					}
					if (static_cast<uint8_t>(s[j]) == 0x1BU && j + 1U < n && s[j + 1U] == '\\') {
						j += 2U;
						break;
					}
					++j;
				}
				i = j;
				continue;
			}
			if (i + 1U < n && static_cast<uint8_t>(s[i + 1U]) >= 0x40U && static_cast<uint8_t>(s[i + 1U]) <= 0x5FU) {
				i += 2U;
				continue;
			}
			++i;
			continue;
		}
		if (b == '\r' || b == '\n' || b == '\t') {
			out.push_back(' ');
			++i;
			continue;
		}
		if (b <= 0x1FU || b == 0x7FU) {
			++i;
			continue;
		}
		if (b <= 0x7FU) {
			out.push_back(s[i]);
			++i;
			continue;
		}
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			++i;
			continue;
		}
		if (cp == 0x2028U || cp == 0x2029U) {
			out.push_back(' ');
			i += seq_len;
			continue;
		}
		if (cp >= 0x80U && cp <= 0x9FU) {
			i += seq_len;
			continue;
		}
		out.append(s.data() + i, seq_len);
		i += seq_len;
	}
	return out;
}

std::string MaskKey(std::string_view key) {
	if (TrimAsciiSpaces(key).empty()) {
		return "(not configured)";
	}
	if (!IsValidUtf8(key) || HasControlOrC1(key)) {
		return "(invalid)";
	}
	const std::string scrubbed = std::string(TrimAsciiSpaces(ScrubControlChars(key)));
	if (scrubbed.empty()) {
		return "(not configured)";
	}
	static constexpr std::array<std::string_view, 10> kPrefixes = {{
	    "pk_live_",
	    "pk_test_",
	    "rk_live_",
	    "rk_test_",
	    "sk_live_",
	    "sk_test_",
	    "rs_live_",
	    "rs_test_",
	    "whsec_",
	    "wgt_",
	}};
	for (std::string_view p : kPrefixes) {
		if (HasPrefixAsciiFold(scrubbed, p)) {
			return scrubbed.substr(0, p.size()) + "****";
		}
	}
	return "****";
}

std::string RedactSecrets(std::string_view input, const std::vector<std::string_view> &explicit_secrets) {
	if (input.empty()) {
		return "";
	}
	const std::string clean = SafeUtf8(input);
	const std::vector<std::string> expanded = ExpandExplicitSecrets(explicit_secrets);

	std::vector<MappedView> views;
	bool exceeded_depth = false;
	BuildMappedViews(clean, views, exceeded_depth);
	if (exceeded_depth) {
		return std::string(kRedactedPlaceholder);
	}

	std::vector<ByteSpan> spans;
	CollectAllSpansAcrossViews(views, expanded, spans);
	const std::string result = spans.empty() ? clean : ApplySpans(clean, std::move(spans));

	// Fail-closed post-check against second-order splice evasion.
	std::vector<MappedView> check_views;
	bool check_exceeded = false;
	BuildMappedViews(result, check_views, check_exceeded);
	if (check_exceeded) {
		return std::string(kRedactedPlaceholder);
	}

	std::vector<ByteSpan> residual;
	CollectAllSpansAcrossViews(check_views, expanded, residual);
	if (!residual.empty()) {
		return std::string(kRedactedPlaceholder);
	}

	return result;
}

std::string RedactSecrets(std::string_view input) {
	static const std::vector<std::string_view> kEmpty;
	return RedactSecrets(input, kEmpty);
}

std::string RedactAndTruncate(std::string_view input, size_t max_codepoints,
                              const std::vector<std::string_view> &explicit_secrets, std::string_view ellipsis) {
	if (max_codepoints == 0U || input.empty()) {
		return "";
	}
	const std::string sanitized = SanitizeRedactedText(input, explicit_secrets);
	const std::string_view trimmed = TrimAsciiSpaces(sanitized);
	if (trimmed.empty()) {
		return "";
	}

	// Build codepoint-to-byte table so truncation never splits multibyte UTF-8 chars or [REDACTED].
	std::vector<size_t> cp_offsets;
	cp_offsets.reserve(trimmed.size() + 1U);
	size_t byte_pos = 0;
	while (byte_pos < trimmed.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(trimmed, byte_pos, cp, seq_len)) {
			seq_len = 1U;
		}
		cp_offsets.push_back(byte_pos);
		byte_pos += seq_len;
	}
	cp_offsets.push_back(trimmed.size());
	const size_t total_cps = cp_offsets.size() - 1U;
	if (total_cps <= max_codepoints) {
		return std::string(trimmed);
	}

	size_t ellipsis_cps = 0;
	size_t ellipsis_utf16 = 0;
	std::string_view eff_ellipsis = ellipsis;
	if (!CountUtf8Metrics(ellipsis, ellipsis_cps, ellipsis_utf16) || ellipsis_cps > max_codepoints) {
		eff_ellipsis = "";
		ellipsis_cps = 0U;
	}

	size_t cut_cp = max_codepoints - ellipsis_cps;
	size_t cut_byte = cp_offsets[cut_cp];

	// Never cut through any [REDACTED] placeholder.
	size_t search_pos = 0;
	while (true) {
		const size_t found = trimmed.find(kRedactedPlaceholder, search_pos);
		if (found == std::string_view::npos || found >= cut_byte) {
			break;
		}
		if (found < cut_byte && cut_byte < found + kRedactedPlaceholder.size()) {
			cut_byte = found;
			break;
		}
		search_pos = found + kRedactedPlaceholder.size();
	}

	if (!eff_ellipsis.empty()) {
		while (cut_byte > 0U && trimmed[cut_byte - 1U] == ' ') {
			--cut_byte;
		}
	}

	std::string out;
	out.reserve(cut_byte + eff_ellipsis.size());
	out.append(trimmed.data(), cut_byte);
	out.append(eff_ellipsis.data(), eff_ellipsis.size());
	return out;
}

// ---------------------------------------------------------------------------
// RFC 9457 ProblemDetails Builder, Security Headers, Parser & Formatter
// ---------------------------------------------------------------------------

std::string_view ErrorKindForStatus(int32_t status) {
	switch (status) {
	case 400:
		return "validation";
	case 401:
		return "authentication";
	case 403:
		return "permission";
	case 404:
		return "not_found";
	case 409:
		return "conflict";
	case 410:
		return "gone";
	case 429:
		return "rate_limit";
	case 500:
		return "server";
	case 503:
		return "unavailable";
	default:
		if (status >= 500) {
			return "server";
		}
		return "api";
	}
}

std::array<HttpHeader, 3> ProblemDetailsResponseHeaders() {
	return {{
	    {"Content-Type", std::string(kProblemContentType)},
	    {"X-Content-Type-Options", "nosniff"},
	    {"Cache-Control", "no-store"},
	}};
}

std::string BuildProblemDetailsJson(const ProblemDetails &problem) {
	const std::string raw_code = std::string(TrimAsciiSpaces(SanitizeRedactedText(problem.code)));
	const std::string safe_code = IsSafeErrorCodeToken(raw_code) ? raw_code : "";
	std::string safe_type = std::string(TrimAsciiSpaces(SanitizeRedactedText(problem.type)));
	if (!IsSafeProblemTypeUri(safe_type)) {
		if (!safe_code.empty()) {
			safe_type = std::string(kErrorCodesBaseUrl) + safe_code;
		} else {
			safe_type = "about:blank";
		}
	}
	const std::string safe_title = RedactAndTruncate(problem.title, 160U);
	const std::string safe_detail = RedactAndTruncate(problem.detail, 512U);
	const std::string safe_field = RedactAndTruncate(problem.field, 128U);
	const std::string safe_instance = RedactAndTruncate(problem.instance, 256U);
	const std::string safe_trace_id = RedactAndTruncate(problem.trace_id, 128U);

	std::string out;
	out.reserve(192U + problem.errors.size() * 64U);
	out.push_back('{');
	out.append("\"type\":");
	out.append(EscapeJsonString(safe_type));
	out.append(",\"title\":");
	out.append(EscapeJsonString(safe_title));
	out.append(",\"status\":");
	out.append(std::to_string(problem.status));
	out.append(",\"detail\":");
	out.append(EscapeJsonString(safe_detail));
	if (!safe_code.empty()) {
		out.append(",\"code\":");
		out.append(EscapeJsonString(safe_code));
	}
	if (!safe_field.empty()) {
		out.append(",\"field\":");
		out.append(EscapeJsonString(safe_field));
	}
	if (!safe_instance.empty()) {
		out.append(",\"instance\":");
		out.append(EscapeJsonString(safe_instance));
	}
	if (!safe_trace_id.empty()) {
		out.append(",\"trace_id\":");
		out.append(EscapeJsonString(safe_trace_id));
	}
	if (!problem.errors.empty()) {
		out.append(",\"errors\":[");
		size_t emitted = 0;
		for (const ProblemFieldError &fe : problem.errors) {
			if (emitted >= kMaxProblemErrors) {
				break;
			}
			if (emitted > 0U) {
				out.push_back(',');
			}
			const std::string fe_code = std::string(TrimAsciiSpaces(SanitizeRedactedText(fe.code)));
			const std::string fe_field = RedactAndTruncate(fe.field, 128U);
			const std::string fe_msg = RedactAndTruncate(fe.message, 240U);
			out.append("{\"code\":");
			out.append(EscapeJsonString(fe_code));
			if (!fe_field.empty()) {
				out.append(",\"field\":");
				out.append(EscapeJsonString(fe_field));
			}
			out.append(",\"message\":");
			out.append(EscapeJsonString(fe_msg));
			out.push_back('}');
			++emitted;
		}
		out.push_back(']');
	}
	out.push_back('}');
	return out;
}

bool ParseProblemDetailsJson(std::string_view json, int32_t fallback_status, ProblemDetails &out_problem) {
	out_problem = {};
	if (json.empty() || json.size() > kMaxProblemJsonBytes) {
		return false;
	}

	JsonReader reader(json);
	if (!reader.Consume('{')) {
		return false;
	}

	ProblemDetails parsed{};
	parsed.status = fallback_status;
	bool has_signal = false;

	reader.SkipWs();
	if (!reader.Consume('}')) {
		while (true) {
			std::string key;
			if (!reader.ParseString(key) || !reader.Consume(':')) {
				return false;
			}
			reader.SkipWs();

			auto parse_opt_string = [&](std::string &target, size_t max_len, bool counts_as_signal) -> bool {
				if (reader.ParseNull()) {
					return true;
				}
				std::string raw;
				if (!reader.ParseString(raw)) {
					return false;
				}
				target = RedactAndTruncate(raw, max_len);
				if (counts_as_signal && !target.empty()) {
					has_signal = true;
				}
				return true;
			};

			if (key == "type") {
				if (!reader.ParseNull()) {
					std::string raw_type;
					if (!reader.ParseString(raw_type)) {
						return false;
					}
					const std::string cleaned = std::string(TrimAsciiSpaces(SanitizeRedactedText(raw_type)));
					if (!IsSafeProblemTypeUri(cleaned)) {
						return false;
					}
					parsed.type = cleaned;
					has_signal = true;
				}
			} else if (key == "title") {
				if (!parse_opt_string(parsed.title, 160U, true)) {
					return false;
				}
			} else if (key == "detail") {
				if (!parse_opt_string(parsed.detail, 512U, true)) {
					return false;
				}
			} else if (key == "code") {
				if (!parse_opt_string(parsed.code, 64U, true)) {
					return false;
				}
			} else if (key == "field") {
				if (!parse_opt_string(parsed.field, 128U, false)) {
					return false;
				}
			} else if (key == "instance") {
				if (!parse_opt_string(parsed.instance, 256U, false)) {
					return false;
				}
			} else if (key == "trace_id") {
				if (!parse_opt_string(parsed.trace_id, 128U, false)) {
					return false;
				}
			} else if (key == "status") {
				if (!reader.ParseNull()) {
					int32_t st = 0;
					if (!reader.ParseInt32(st)) {
						return false;
					}
					if (st >= 100 && st <= 599) {
						parsed.status = st;
					}
				}
			} else if (key == "errors") {
				if (!reader.ParseNull()) {
					if (!reader.Consume('[')) {
						return false;
					}
					reader.SkipWs();
					if (!reader.Consume(']')) {
						while (true) {
							if (!reader.Consume('{')) {
								return false;
							}
							ProblemFieldError fe{};
							reader.SkipWs();
							if (!reader.Consume('}')) {
								while (true) {
									std::string ek;
									if (!reader.ParseString(ek) || !reader.Consume(':')) {
										return false;
									}
									reader.SkipWs();
									if (ek == "code") {
										if (!parse_opt_string(fe.code, 64U, false)) {
											return false;
										}
									} else if (ek == "field") {
										if (!parse_opt_string(fe.field, 128U, false)) {
											return false;
										}
									} else if (ek == "message") {
										if (!parse_opt_string(fe.message, 240U, false)) {
											return false;
										}
									} else {
										if (!reader.SkipValue(2U)) {
											return false;
										}
									}
									if (reader.Consume('}')) {
										break;
									}
									if (!reader.Consume(',')) {
										return false;
									}
								}
							}
							if (parsed.errors.size() >= kMaxProblemErrors) {
								return false;
							}
							parsed.errors.push_back(std::move(fe));
							has_signal = true;
							if (reader.Consume(']')) {
								break;
							}
							if (!reader.Consume(',')) {
								return false;
							}
						}
					}
				}
			} else {
				if (!reader.SkipValue(1U)) {
					return false;
				}
			}

			if (reader.Consume('}')) {
				break;
			}
			if (!reader.Consume(',')) {
				return false;
			}
		}
	}

	reader.SkipWs();
	if (!reader.AtEnd() || !has_signal) {
		return false;
	}

	out_problem = std::move(parsed);
	return true;
}

std::string FormatProblemDetails(const ProblemDetails &problem) {
	std::string out = "Paymos API HTTP " + std::to_string(problem.status);
	const std::string safe_code = std::string(TrimAsciiSpaces(SanitizeRedactedText(problem.code)));
	const std::string safe_detail = RedactAndTruncate(problem.detail, 512U);
	const std::string safe_title = RedactAndTruncate(problem.title, 160U);
	const std::string safe_field = RedactAndTruncate(problem.field, 128U);

	if (!safe_code.empty()) {
		out.append(" [");
		out.append(safe_code);
		out.push_back(']');
	}
	if (!safe_detail.empty()) {
		out.append(": ");
		out.append(safe_detail);
	} else if (!safe_title.empty()) {
		out.append(": ");
		out.append(safe_title);
	}
	if (!safe_field.empty()) {
		out.append(" (field: ");
		out.append(safe_field);
		out.push_back(')');
	}
	if (!problem.errors.empty()) {
		bool any_emitted = false;
		for (const ProblemFieldError &fe : problem.errors) {
			const std::string fc = std::string(TrimAsciiSpaces(SanitizeRedactedText(fe.code)));
			const std::string ff = RedactAndTruncate(fe.field, 128U);
			const std::string fm = RedactAndTruncate(fe.message, 240U);
			if (fc.empty() && ff.empty() && fm.empty()) {
				continue;
			}
			out.append(any_emitted ? "; " : " - ");
			any_emitted = true;
			if (!ff.empty()) {
				out.append(ff);
				out.append(": ");
			}
			if (!fm.empty()) {
				out.append(fm);
				if (!fc.empty()) {
					out.append(" [");
					out.append(fc);
					out.push_back(']');
				}
			} else if (!fc.empty()) {
				out.append(fc);
			}
		}
	}
	return out;
}

} // namespace paymos
