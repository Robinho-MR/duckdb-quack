#pragma once

#include <cstdint>
#include <string>

namespace quack {

std::string Lower(std::string text);

//! A `quack:host:port` endpoint
class QuackUri {
public:
	QuackUri() : QuackUri("quack:localhost") {
	}
	explicit QuackUri(std::string uri_p, bool ssl_p = true);
	QuackUri(const QuackUri &uri, uint16_t new_port);

	//! The http(s):// URL of the endpoint
	std::string Http() const;
	const std::string &Uri() const {
		return uri;
	}
	//! The canonical form, as secret scopes are matched against
	std::string CanonicalUri() const {
		return "quack:" + (ipv6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
	}
	const std::string &Host() const {
		return host;
	}
	uint16_t Port() const {
		return port;
	}
	bool Ssl() const {
		return ssl;
	}
	void SetSsl(bool ssl_p) {
		ssl = ssl_p;
	}
	const std::string &SslFingerprint() const {
		return ssl_fingerprint;
	}
	void SetSslFingerprint(const std::string &fingerprint) {
		ssl_fingerprint = NormalizeFingerprint(fingerprint);
	}
	static std::string NormalizeFingerprint(const std::string &fingerprint);
	bool IPv6() const {
		return ipv6;
	}
	bool IsLocal() const {
		return Lower(host) == "localhost" || host == "127.0.0.1" || host == "::1";
	}

private:
	bool ssl;
	bool ipv6 = false;
	std::string host;
	uint16_t port = 9494;
	std::string uri;
	std::string ssl_fingerprint;
};

std::string Trim(std::string text);
bool CIEquals(const std::string &a, const std::string &b);
//! The SQL string literal of `text`
std::string SqlString(const std::string &text);
//! The SQL identifier of `name`, always quoted
std::string SqlIdentifier(const std::string &name);

} // namespace quack
