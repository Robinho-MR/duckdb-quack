//===----------------------------------------------------------------------===//
// HTTP(S) transport of the Quack protocol, on the vendored httplib and OpenSSL
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_uri.hpp"

#include "duckdb_cpp.hpp"

#include <mutex>

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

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

//! An HTTP(S) server answering POST /quack with a handler
class HttpServer {
public:
	using Handler = std::function<std::string(const std::string &body, const std::string &client_address)>;

	//! Binds the socket; `uri` gets the port bound when it asked for port 0. Listens on a thread of its own.
	HttpServer(QuackUri &uri, const std::string &ssl_cert_file, const std::string &ssl_key_file, idx_t max_connections,
	           idx_t keep_alive_timeout, Handler handler);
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
//! The default certificate directory, ~/.duckdb/extension_data/quack, created when missing
//! The certificate directory under the given home directory, or under $HOME when it is empty
std::string DefaultCertificateDirectory(const std::string &home_directory = std::string());
std::string CertificateFile(const std::string &directory);
std::string PrivateKeyFile(const std::string &directory);
bool FileExists(const std::string &path);
void CreateDirectories(const std::string &path);
//! Generates a self-signed certificate for localhost and its private key
void GenerateKeys(const std::string &cert_file, const std::string &key_file);
//! The SHA-256 fingerprint of a PEM certificate file, as colon-separated hex
std::string CertificateFingerprint(const std::string &cert_file);
} // namespace tls

} // namespace quack
