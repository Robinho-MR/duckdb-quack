//===----------------------------------------------------------------------===//
// HTTP(S) transport of the Quack protocol, on the vendored httplib and OpenSSL
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_uri.hpp"

#include "duckdb_cpp.hpp"

#include <mutex>
#include <optional>

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

struct ssl_ctx_st;

namespace duckdb_httplib_openssl {
class Client;
class Server;
} // namespace duckdb_httplib_openssl

namespace quack {

using duckdb::cxx::idx_t;

//! One keep-alive connection to a Quack server. Not thread-safe: a client uses one per request at a time.
class HttpTransport {
public:
	HttpTransport(const QuackUri &uri, int64_t timeout_seconds,
	              std::vector<std::pair<std::string, std::string>> extra_headers);
	~HttpTransport();

	//! POSTs a request body to /quack and returns the response body. Throws an IO error on transport failure.
	std::string Post(const std::string &body);
	//! Bounds the transport for a final best-effort request on teardown
	void PrepareTeardownRequest();

private:
	QuackUri uri;
	std::unique_ptr<duckdb_httplib_openssl::Client> client;
};

//! The certificate and private key a server presents, as a pair of PEM files
struct ServerCertificate {
	std::string cert_file;
	std::string key_file;
};

//! How a server listens: without TLS, with the default pair (generated when missing) or with the given files
struct ServerTlsConfig {
	enum class Mode : uint8_t { DISABLED, DEFAULT_CERTIFICATE, CERTIFICATE };

	Mode mode = Mode::DISABLED;
	ServerCertificate certificate;

	bool Enabled() const {
		return mode != Mode::DISABLED;
	}
};

//! An HTTP(S) server answering POST /quack with a handler
class HttpServer {
public:
	using Handler = std::function<std::string(const std::string &body, const std::string &client_address)>;

	//! Binds the socket; `uri` gets the port bound when it asked for port 0. Listens on a thread of its own, over
	//! TLS with `certificate` when there is one.
	HttpServer(duckdb::cxx::Context &context, QuackUri &uri, const std::optional<ServerCertificate> &certificate,
	           idx_t max_connections, idx_t keep_alive_timeout, Handler handler);
	~HttpServer();

	//! Stops accepting connections. Safe from a request handler.
	void StopAccepting();
	//! Stops accepting and joins the listener. Must not be called from a request handler.
	void Close();

	const std::string &SslFingerprint() const {
		return ssl_fingerprint;
	}

private:
	std::unique_ptr<duckdb_httplib_openssl::Server> server;
	std::thread listen_thread;
	std::mutex state_lock;
	bool running = false;
	bool closed = false;
	Handler handler;
	std::string ssl_fingerprint;
};

namespace tls {
//! The pair in `directory`, by default `<home>/.duckdb/extension_data/quack`; generated when neither file exists,
//! an error when only one does. The directory is created when missing.
ServerCertificate GetOrGenerate(duckdb::cxx::Context &context, const std::string &directory, bool &generated);
//! The certificate a server with this configuration presents; generates the default pair when missing
ServerCertificate Resolve(duckdb::cxx::Context &context, const ServerTlsConfig &config);
//! The SHA-256 fingerprint of the first certificate in a PEM file, as colon-separated hex
std::string CertificateFingerprint(duckdb::cxx::Context &context, const std::string &cert_file);
//! A whole file, read through DuckDB's file system
std::string ReadFile(duckdb::cxx::FileSystem &fs, const std::string &filename);
//! Adds the certificates after the first in the PEM text, the intermediates, to the server's chain
void AddIntermediates(ssl_ctx_st &ssl_context, const std::string &cert_file, const std::string &certificate_pem);
} // namespace tls

} // namespace quack
