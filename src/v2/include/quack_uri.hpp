#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace quack {

std::string Lower(std::string text);

//! Where a Quack server is: `quack:host:port`, parsed strictly
class QuackAddress {
public:
	//! The URI used if the user has not defined one
	static constexpr const char *DEFAULT_URI = "quack:localhost";
	//! The port used if the URI names none
	static constexpr uint16_t DEFAULT_PORT = 9494;

	explicit QuackAddress(const std::string &uri);

	//! The address with another port, e.g. the one bound for port 0
	QuackAddress WithPort(uint16_t new_port) const;
	bool operator==(const QuackAddress &other) const {
		return ipv6 == other.ipv6 && host == other.host && port == other.port;
	}
	bool operator!=(const QuackAddress &other) const {
		return !(*this == other);
	}

	const std::string &Host() const {
		return host;
	}
	uint16_t Port() const {
		return port;
	}
	bool IPv6() const {
		return ipv6;
	}
	//! Whether the host is this machine: `localhost`, `127.0.0.1` or `::1`
	bool IsLocal() const;
	//! e.g. `https://localhost:9494`
	std::string HttpUrl(bool ssl) const;
	//! The canonical spelling `quack:host:port`, in lower case with an IPv6 host in brackets: the spelling that is
	//! shown and that a running server is registered under
	std::string ToString() const;

private:
	bool ipv6 = false;
	std::string host;
	uint16_t port = DEFAULT_PORT;
};

//! The servers a quack secret applies to: every server (`quack:`), every port of one host (`quack:host`) or one
//! server (`quack:host:port`)
class QuackScope {
public:
	static constexpr const char *ALL_SERVERS = "quack:";

	explicit QuackScope(const std::string &scope);
	//! The scope of the server at this address and no other
	static QuackScope Server(const QuackAddress &address);
	//! The scope of every port of the host of this address
	static QuackScope Host(const QuackAddress &address);

	//! The server the scope leads to: none for every server, the default port when it names no port
	std::optional<QuackAddress> Address() const;
	//! The canonical spelling, in which a scope is stored
	const std::string &ToString() const {
		return canonical;
	}

private:
	std::string canonical;
};

//! How a client reaches a server, or what a server listens on: the address, TLS and a pinned certificate
class QuackUri {
public:
	QuackUri() : QuackUri(QuackAddress(QuackAddress::DEFAULT_URI)) {
	}
	explicit QuackUri(const QuackAddress &address_p, bool ssl_p = true);
	explicit QuackUri(const std::string &uri_p, bool ssl_p = true) : QuackUri(QuackAddress(uri_p), ssl_p) {
	}
	QuackUri(const QuackUri &uri, uint16_t new_port);

	//! The http(s):// URL of the endpoint
	std::string Http() const {
		return address.HttpUrl(ssl);
	}
	//! The canonical `quack:host:port`
	const std::string &Uri() const {
		return uri;
	}
	const QuackAddress &Address() const {
		return address;
	}
	const std::string &Host() const {
		return address.Host();
	}
	uint16_t Port() const {
		return address.Port();
	}
	bool IPv6() const {
		return address.IPv6();
	}
	bool IsLocal() const {
		return address.IsLocal();
	}
	bool Ssl() const {
		return ssl;
	}
	void SetSsl(bool ssl_p) {
		ssl = ssl_p;
	}
	//! Normalized SHA-256 fingerprint of the one certificate the client trusts; empty for CA verification
	const std::string &SslFingerprint() const {
		return ssl_fingerprint;
	}
	void SetSslFingerprint(const std::string &fingerprint) {
		ssl_fingerprint = NormalizeFingerprint(fingerprint);
	}
	//! The CA certificate file the server is verified against (httpfs's `ca_cert_file`); empty for the default
	const std::string &CaCertFile() const {
		return ca_cert_file;
	}
	void SetCaCertFile(const std::string &file) {
		ca_cert_file = file;
	}
	static std::string NormalizeFingerprint(const std::string &fingerprint);

private:
	QuackAddress address;
	bool ssl;
	std::string uri;
	std::string ssl_fingerprint;
	std::string ca_cert_file;
};

std::string Trim(std::string text);
bool CIEquals(const std::string &a, const std::string &b);
//! The SQL string literal of `text`
std::string SqlString(const std::string &text);
//! The SQL identifier of `name`, always quoted
std::string SqlIdentifier(const std::string &name);

} // namespace quack
