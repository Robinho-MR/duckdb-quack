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

QuackUri::QuackUri(const QuackUri &input_p, uint16_t new_port)
    : ssl(input_p.Ssl()), ipv6(input_p.IPv6()), host(input_p.Host()), port(new_port),
      ssl_fingerprint(input_p.SslFingerprint()) {
	uri = CanonicalUri();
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

QuackUri::QuackUri(std::string uri_p, bool ssl_p) : ssl(ssl_p), uri(Trim(std::move(uri_p))) {
	std::string remainder;
	if (StartsWith(uri, "quack://")) {
		remainder = uri.substr(strlen("quack://"));
	} else if (StartsWith(uri, "quack:")) {
		remainder = uri.substr(strlen("quack:"));
	} else {
		throw InvalidInputException("Invalid DuckDB Quack RPC URI, needs to start with 'quack:'");
	}
	if (remainder.empty()) {
		throw InvalidInputException("Missing hostname");
	}
	if (StartsWith(remainder, "[")) {
		auto pos = remainder.find(']');
		if (pos == std::string::npos) {
			throw InvalidInputException("Invalid IPv6 URL, missing ']'");
		}
		ipv6 = true;
		host = remainder.substr(1, pos - 1);
		if (host.empty()) {
			throw InvalidInputException("Missing IPv6 Address");
		}
		remainder = remainder.substr(pos + 1);
	}
	auto pos = remainder.find(':');
	if (pos != std::string::npos) {
		auto port_str = remainder.substr(pos + 1);
		if (port_str.empty()) {
			throw InvalidInputException("Invalid Port \"\"");
		}
		int raw_port;
		try {
			size_t parsed = 0;
			raw_port = std::stoi(port_str, &parsed);
			if (parsed != port_str.size() || raw_port < 0 || raw_port > 65535) {
				throw std::out_of_range("port");
			}
		} catch (std::exception &) {
			throw InvalidInputException("Invalid Port \"" + port_str + "\" - must be between 0 and 65535");
		}
		port = static_cast<uint16_t>(raw_port);
		remainder = remainder.substr(0, pos);
	}
	if (!ipv6) {
		host = remainder;
	}
}

std::string QuackUri::Http() const {
	return std::string("http") + (ssl ? "s" : "") + "://" + (ipv6 ? "[" + host + "]" : host) + ":" +
	       std::to_string(port);
}

} // namespace quack
