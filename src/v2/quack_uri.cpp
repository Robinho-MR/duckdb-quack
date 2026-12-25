#include "quack_uri.hpp"

#include "duckdb_cpp.hpp"

#include <cctype>
#include <cstring>

namespace quack {

using namespace duckdb::cxx;

std::string Lower(std::string text) {
	for (auto &c : text) {
		c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	}
	return text;
}

std::string Trim(std::string text) {
	auto begin = text.find_first_not_of(" \t\n\r");
	if (begin == std::string::npos) {
		return std::string();
	}
	auto end = text.find_last_not_of(" \t\n\r");
	return text.substr(begin, end - begin + 1);
}

bool CIEquals(const std::string &a, const std::string &b) {
	return Lower(a) == Lower(b);
}

std::string SqlString(const std::string &text) {
	std::string result = "'";
	for (auto c : text) {
		if (c == '\'') {
			result += "''";
		} else {
			result += c;
		}
	}
	return result + "'";
}

std::string SqlIdentifier(const std::string &name) {
	std::string result = "\"";
	for (auto c : name) {
		if (c == '"') {
			result += "\"\"";
		} else {
			result += c;
		}
	}
	return result + "\"";
}

static bool StartsWith(const std::string &text, const char *prefix) {
	return text.compare(0, strlen(prefix), prefix) == 0;
}

//! Removes the prefix from the input, if it matches
static bool Take(std::string &input, const std::string &prefix) {
	if (input.compare(0, prefix.size(), prefix) != 0) {
		return false;
	}
	input.erase(0, prefix.size());
	return true;
}

//! Removes and returns everything in front of `delimiter`, or the entire input if it has none
static std::string TakeUntil(std::string &input, char delimiter) {
	auto result = input.substr(0, input.find(delimiter));
	input.erase(0, result.size());
	return result;
}

//! A port number: decimal digits only, with a value between 0 and 65535
static bool TryParsePort(const std::string &input, uint16_t &result) {
	uint32_t port = 0;
	for (auto c : input) {
		if (c < '0' || c > '9') {
			return false;
		}
		// checked at every digit, so that the value cannot overflow however many digits there are
		port = port * 10 + static_cast<uint32_t>(c - '0');
		if (port > 65535) {
			return false;
		}
	}
	result = static_cast<uint16_t>(port);
	return !input.empty();
}

namespace {

struct ParsedUri {
	bool ipv6 = false;
	std::string host;
	std::optional<uint16_t> port;
};

} // namespace

static ParsedUri ParseUri(const std::string &uri_p) {
	auto uri = Trim(Lower(uri_p));
	if (!(Take(uri, "quack://") || Take(uri, "quack:"))) {
		throw InvalidInputException("Invalid DuckDB Quack RPC URI, needs to start with 'quack:'");
	}
	ParsedUri result;
	result.ipv6 = Take(uri, "[");
	result.host = TakeUntil(uri, result.ipv6 ? ']' : ':');
	if (result.ipv6 && !Take(uri, "]")) {
		throw InvalidInputException("Invalid IPv6 URL, missing ']'");
	}
	if (result.host.empty()) {
		throw InvalidInputException("Missing hostname");
	}
	if (result.host.find_first_of("/?#@[] \t") != std::string::npos) {
		throw InvalidInputException("Invalid hostname \"" + result.host + "\"");
	}
	if (Take(uri, ":")) {
		uint16_t port;
		if (!TryParsePort(uri, port)) {
			throw InvalidInputException("Invalid Port \"" + uri + "\" - must be a number between 0 and 65535");
		}
		result.port = port;
	} else if (!uri.empty()) {
		throw InvalidInputException("Invalid Quack URI \"" + uri_p + "\": unexpected \"" + uri + "\" after the host");
	}
	return result;
}

//! The host the way it is written in a URI
static std::string UriHost(bool ipv6, const std::string &host) {
	return ipv6 ? "[" + host + "]" : host;
}

QuackAddress::QuackAddress(const std::string &uri) {
	auto parsed = ParseUri(uri);
	ipv6 = parsed.ipv6;
	host = std::move(parsed.host);
	port = parsed.port.value_or(DEFAULT_PORT);
}

QuackAddress QuackAddress::WithPort(uint16_t new_port) const {
	auto result = *this;
	result.port = new_port;
	return result;
}

bool QuackAddress::IsLocal() const {
	return host == "localhost" || host == "127.0.0.1" || host == "::1";
}

std::string QuackAddress::HttpUrl(bool ssl) const {
	return std::string("http") + (ssl ? "s" : "") + "://" + UriHost(ipv6, host) + ":" + std::to_string(port);
}

std::string QuackAddress::ToString() const {
	return "quack:" + UriHost(ipv6, host) + ":" + std::to_string(port);
}

QuackScope::QuackScope(const std::string &scope_p) : canonical(ALL_SERVERS) {
	auto scope = Trim(Lower(scope_p));
	if (scope.empty() || scope == "quack:" || scope == "quack://") {
		return;
	}
	auto parsed = ParseUri(scope_p);
	canonical += UriHost(parsed.ipv6, parsed.host);
	if (parsed.port) {
		canonical += ":" + std::to_string(*parsed.port);
	}
}

QuackScope QuackScope::Server(const QuackAddress &address) {
	return QuackScope(address.ToString());
}

QuackScope QuackScope::Host(const QuackAddress &address) {
	return QuackScope(ALL_SERVERS + UriHost(address.IPv6(), address.Host()));
}

std::optional<QuackAddress> QuackScope::Address() const {
	if (canonical == ALL_SERVERS) {
		return std::nullopt;
	}
	return QuackAddress(canonical);
}

QuackUri::QuackUri(const QuackAddress &address_p, bool ssl_p)
    : address(address_p), ssl(ssl_p), uri(address_p.ToString()) {
}

QuackUri::QuackUri(const QuackUri &input_p, uint16_t new_port)
    : address(input_p.address.WithPort(new_port)), ssl(input_p.ssl), uri(address.ToString()),
      ssl_fingerprint(input_p.ssl_fingerprint), ca_cert_file(input_p.ca_cert_file) {
}

std::string QuackUri::NormalizeFingerprint(const std::string &fingerprint) {
	auto trimmed = Trim(fingerprint);
	if (StartsWith(Lower(trimmed), "sha256:")) {
		trimmed = trimmed.substr(strlen("sha256:"));
	}
	std::string result;
	for (auto c : trimmed) {
		if (c == ':' || c == ' ') {
			continue;
		}
		if (!std::isxdigit(static_cast<unsigned char>(c))) {
			throw InvalidInputException("Invalid SSL fingerprint \"" + fingerprint +
			                            "\": expected the SHA-256 fingerprint of the server certificate as hex digits, "
			                            "optionally separated by colons");
		}
		result += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	}
	if (result.size() != 64) {
		throw InvalidInputException("Invalid SSL fingerprint \"" + fingerprint +
		                            "\": a SHA-256 fingerprint has 64 hex digits, got " +
		                            std::to_string(result.size()));
	}
	return result;
}

} // namespace quack
