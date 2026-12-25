#include "quack_http.hpp"

#include "httplib.hpp"

#include <openssl/encoder.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <unordered_set>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace quack {

using namespace duckdb::cxx;
namespace http = duckdb_httplib_openssl;

//===--------------------------------------------------------------------===//
// Client transport
//===--------------------------------------------------------------------===//
HttpTransport::HttpTransport(const QuackUri &uri_p, int64_t timeout_seconds,
                             std::vector<std::pair<std::string, std::string>> extra_headers)
    : uri(uri_p) {
	client = std::make_unique<http::Client>(uri.Http());
	if (uri.Ssl()) {
		if (!uri.SslFingerprint().empty()) {
			// The pin is the whole trust decision: accept exactly the certificate with this fingerprint
			auto expected = uri.SslFingerprint();
			client->set_session_verifier([expected](http::tls::session_t session) -> http::SSLVerifierResponse {
				auto ssl = static_cast<SSL *>(session);
				auto cert = SSL_get1_peer_certificate(ssl);
				if (!cert) {
					return http::SSLVerifierResponse::CertificateRejected;
				}
				unsigned char digest[EVP_MAX_MD_SIZE];
				unsigned int digest_length = 0;
				bool ok = X509_digest(cert, EVP_sha256(), digest, &digest_length);
				X509_free(cert);
				if (!ok) {
					return http::SSLVerifierResponse::CertificateRejected;
				}
				static const char *HEX = "0123456789ABCDEF";
				std::string fingerprint;
				for (unsigned int i = 0; i < digest_length; i++) {
					fingerprint += HEX[digest[i] >> 4];
					fingerprint += HEX[digest[i] & 0x0F];
				}
				return fingerprint == expected ? http::SSLVerifierResponse::CertificateAccepted
				                               : http::SSLVerifierResponse::CertificateRejected;
			});
		} else {
			client->enable_server_certificate_verification(true);
		}
	}
	client->set_keep_alive(true);
	client->set_tcp_nodelay(true);
	if (timeout_seconds > 0) {
		client->set_connection_timeout(static_cast<time_t>(timeout_seconds), 0);
		client->set_read_timeout(static_cast<time_t>(timeout_seconds), 0);
		client->set_write_timeout(static_cast<time_t>(timeout_seconds), 0);
	}
	if (!extra_headers.empty()) {
		http::Headers headers;
		for (auto &header : extra_headers) {
			headers.emplace(header.first, header.second);
		}
		client->set_default_headers(std::move(headers));
	}
}

HttpTransport::~HttpTransport() {
}

void HttpTransport::PrepareTeardownRequest() {
	client->set_connection_timeout(2, 0);
	client->set_read_timeout(2, 0);
	client->set_write_timeout(2, 0);
}

std::string HttpTransport::Post(const std::string &body) {
	auto result = client->Post("/quack", body.data(), body.size(), "application/vnd.duckdb");
	if (!result) {
		auto error = result.error();
		if (error == http::Error::SSLServerVerification) {
			if (!uri.SslFingerprint().empty()) {
				throw IOException("Failed to send message: the certificate presented by " + uri.Http() +
				                  " does not match the pinned ssl_fingerprint");
			}
			throw IOException("Failed to send message: the certificate presented by " + uri.Http() +
			                  " could not be verified");
		}
		throw IOException("Failed to send message: " + http::to_string(error) + " error for HTTP POST to '" +
		                  uri.Http() + "/quack'");
	}
	if (result->status != 200) {
		throw IOException("Failed to send message: HTTP " + std::to_string(result->status) + " for HTTP POST to '" +
		                  uri.Http() + "/quack'");
	}
	return std::move(result->body);
}

//===--------------------------------------------------------------------===//
// Server
//===--------------------------------------------------------------------===//
//! httplib hands each accepted socket to the task queue as one task spanning the connection's keep-alive lifetime,
//! so a fixed pool deadlocks once idle connections pin every worker. This pool grows a thread per connection up to
//! `max_threads` and sheds at the cap.
class ElasticThreadPool final : public http::TaskQueue {
public:
	explicit ElasticThreadPool(idx_t max_threads_p) : max_threads(max_threads_p) {
	}
	~ElasticThreadPool() override {
		shutdown();
	}

	bool enqueue(std::function<void()> fn) override {
		std::unique_lock<std::mutex> guard(lock);
		JoinFinishedWorkers(guard);
		if (shutting_down) {
			return false;
		}
		if (idle_workers > jobs.size()) {
			jobs.push_back(std::move(fn));
			cv.notify_one();
			return true;
		}
		if (live_workers >= max_threads) {
			return false;
		}
		jobs.push_back(std::move(fn));
		try {
			workers.emplace_back(&ElasticThreadPool::WorkerLoop, this);
		} catch (...) {
			jobs.pop_back();
			return false;
		}
		live_workers++;
		return true;
	}

	void shutdown() override {
		std::unique_lock<std::mutex> guard(lock);
		if (!shutting_down) {
			shutting_down = true;
			cv.notify_all();
		}
		done_cv.wait(guard, [&] { return live_workers == 0; });
		JoinFinishedWorkers(guard);
	}

private:
	void WorkerLoop() {
		std::unique_lock<std::mutex> guard(lock);
		for (;;) {
			idle_workers++;
			bool has_work = cv.wait_for(guard, std::chrono::milliseconds(IDLE_WORKER_TIMEOUT_MS),
			                            [&] { return !jobs.empty() || shutting_down; });
			idle_workers--;
			if (!jobs.empty()) {
				auto fn = std::move(jobs.front());
				jobs.pop_front();
				guard.unlock();
				fn();
				guard.lock();
				continue;
			}
			if (shutting_down || !has_work) {
				break;
			}
		}
		live_workers--;
		finished_workers.insert(std::this_thread::get_id());
		if (shutting_down && live_workers == 0) {
			done_cv.notify_all();
		}
	}

	void JoinFinishedWorkers(std::unique_lock<std::mutex> &guard) {
		if (finished_workers.empty()) {
			return;
		}
		std::vector<std::thread> to_join;
		for (auto it = workers.begin(); it != workers.end();) {
			if (finished_workers.count(it->get_id())) {
				finished_workers.erase(it->get_id());
				to_join.push_back(std::move(*it));
				it = workers.erase(it);
			} else {
				++it;
			}
		}
		guard.unlock();
		for (auto &thread : to_join) {
			thread.join();
		}
		guard.lock();
	}

	static constexpr uint64_t IDLE_WORKER_TIMEOUT_MS = 30000;
	const idx_t max_threads;
	std::mutex lock;
	std::condition_variable cv;
	std::condition_variable done_cv;
	std::deque<std::function<void()>> jobs;
	std::vector<std::thread> workers;
	std::unordered_set<std::thread::id> finished_workers;
	idx_t live_workers = 0;
	idx_t idle_workers = 0;
	bool shutting_down = false;
};

HttpServer::HttpServer(Context &context, QuackUri &uri, const std::optional<ServerCertificate> &certificate,
                       idx_t max_connections, idx_t keep_alive_timeout, Handler handler_p)
    : handler(std::move(handler_p)) {
	if (certificate) {
		auto &cert_file = certificate->cert_file;
		auto &key_file = certificate->key_file;
		server = std::make_unique<http::SSLServer>(cert_file.c_str(), key_file.c_str());
		if (!server->is_valid()) {
			throw IOException("Failed to set up TLS for the DuckDB Quack RPC server from certificate " + cert_file +
			                  " and key " + key_file);
		}
		ssl_fingerprint = tls::CertificateFingerprint(context, cert_file);
	} else {
		server = std::make_unique<http::Server>();
	}
	max_connections = max_connections == 0 ? 1 : max_connections;
	server->new_task_queue = [max_connections] {
		return new ElasticThreadPool(max_connections);
	};
	server->set_keep_alive_max_count(1 << 20);
	server->set_keep_alive_timeout(static_cast<time_t>(keep_alive_timeout == 0 ? 1 : keep_alive_timeout));
	server->set_tcp_nodelay(true);
	server->Get("/", [](const http::Request &, http::Response &res) {
		res.set_content("This is a DuckDB Quack RPC endpoint. Use ATTACH 'quack:...' to connect here.\n", "text/plain");
	});
	server->Options("/quack", [](const http::Request &, http::Response &res) {
		res.set_header("Access-Control-Allow-Origin", "*");
		res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
		res.set_header("Access-Control-Allow-Headers", "*");
		res.status = 204;
	});
	server->Post("/quack", [this](const http::Request &req, http::Response &res) {
		res.set_header("Access-Control-Allow-Origin", "*");
		auto response = handler(req.body, req.remote_addr);
		res.set_content(response, "application/vnd.duckdb");
	});
	if (!server->is_valid()) {
		throw IOException("Failed to instantiate DuckDB server at " + uri.Uri() + " / " + uri.Http());
	}
	bool success;
	if (uri.Port() == 0) {
		int actual_port = server->bind_to_any_port(uri.Host());
		success = actual_port >= 0;
		if (success) {
			uri = QuackUri(uri, static_cast<uint16_t>(actual_port));
		}
	} else {
		success = server->bind_to_port(uri.Host(), uri.Port());
	}
	if (!success) {
		throw IOException("Failed to bind DuckDB Quack RPC server to " + uri.Http() +
		                  " (address in use, permission denied, or invalid host/port)");
	}
	running = true;
	listen_thread = std::thread([this] {
		try {
			server->listen_after_bind();
		} catch (...) {
		}
	});
}

void HttpServer::StopAccepting() {
	std::lock_guard<std::mutex> guard(state_lock);
	if (running) {
		server->wait_until_ready();
		server->stop();
		running = false;
	}
	closed = true;
}

void HttpServer::Close() {
	StopAccepting();
	if (listen_thread.joinable() && listen_thread.get_id() != std::this_thread::get_id()) {
		listen_thread.join();
	}
}

HttpServer::~HttpServer() {
	try {
		Close();
	} catch (...) {
	}
	if (listen_thread.joinable()) {
		listen_thread.detach();
	}
}

//===--------------------------------------------------------------------===//
// TLS keys
//===--------------------------------------------------------------------===//
namespace tls {

static constexpr const char *CERTIFICATE_FILE = "server.pem";
static constexpr const char *PRIVATE_KEY_FILE = "private_key.pem";

static std::string JoinPath(const std::string &directory, const std::string &name) {
#ifdef _WIN32
	const char separator = '\\';
#else
	const char separator = '/';
#endif
	if (!directory.empty() && (directory.back() == '/' || directory.back() == separator)) {
		return directory + name;
	}
	return directory + separator + name;
}

//! The given directory, else `<home>/.duckdb/extension_data/quack`; created if missing
static std::string ResolveCertificateDirectory(FileSystem &fs, const std::string &directory_p) {
	auto directory = directory_p;
	if (directory.empty()) {
		auto home = fs.Expand("~");
		if (home.empty() || home == "~") {
			throw IOException("Cannot find the home directory for the default certificate directory");
		}
		directory = JoinPath(JoinPath(JoinPath(home, ".duckdb"), "extension_data"), "quack");
	}
	fs.CreateDirectory(directory);
	return directory;
}

//! Whether the pair exists; half of one is an error
static bool PairExists(FileSystem &fs, const std::string &cert_file, const std::string &key_file) {
	auto has_cert = fs.Exists(cert_file);
	auto has_key = fs.Exists(key_file);
	if (has_cert != has_key) {
		throw InvalidConfigurationException("Incomplete certificate pair: only \"" + (has_cert ? cert_file : key_file) +
		                                    "\" exists - remove it to generate a new pair");
	}
	return has_cert && has_key;
}

static void GenerateKeys(const std::string &cert_filename, const std::string &private_key_filename);

ServerCertificate GetOrGenerate(Context &context, const std::string &directory_p, bool &generated) {
	auto fs = context.GetFileSystem();
	auto directory = ResolveCertificateDirectory(fs, directory_p);
	ServerCertificate result {JoinPath(directory, CERTIFICATE_FILE), JoinPath(directory, PRIVATE_KEY_FILE)};
	generated = !PairExists(fs, result.cert_file, result.key_file);
	if (generated) {
		GenerateKeys(result.cert_file, result.key_file);
	}
	return result;
}

ServerCertificate Resolve(Context &context, const ServerTlsConfig &config) {
	switch (config.mode) {
	case ServerTlsConfig::Mode::CERTIFICATE:
		return config.certificate;
	case ServerTlsConfig::Mode::DEFAULT_CERTIFICATE: {
		bool generated;
		return GetOrGenerate(context, std::string(), generated);
	}
	default:
		throw InternalException("A server without TLS has no certificate");
	}
}

static std::string Fingerprint(X509 *cert) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_length = 0;
	if (!X509_digest(cert, EVP_sha256(), digest, &digest_length)) {
		throw IOException("Failed to compute certificate fingerprint");
	}
	static const char *HEX = "0123456789ABCDEF";
	std::string result;
	for (unsigned int i = 0; i < digest_length; i++) {
		if (i > 0) {
			result += ':';
		}
		result += HEX[digest[i] >> 4];
		result += HEX[digest[i] & 0x0F];
	}
	return result;
}

std::string CertificateFingerprint(Context &, const std::string &cert_filename) {
	std::unique_ptr<BIO, void (*)(BIO *)> cert_file {BIO_new_file(cert_filename.c_str(), "rb"), BIO_free_all};
	if (!cert_file) {
		throw IOException("Failed to open certificate file " + cert_filename);
	}
	std::unique_ptr<X509, void (*)(X509 *)> cert {PEM_read_bio_X509(cert_file.get(), nullptr, nullptr, nullptr),
	                                              X509_free};
	if (!cert) {
		throw IOException("Failed to read a PEM certificate from " + cert_filename);
	}
	return Fingerprint(cert.get());
}

static constexpr int RSA_KEY_LENGTH = 4096;
static constexpr long DAYS_VALID = 365;

static void GenerateKeys(const std::string &cert_filename, const std::string &private_key_filename) {
	std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX *)> rsa_ctx {EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr),
	                                                                 EVP_PKEY_CTX_free};
	if (!rsa_ctx) {
		throw IOException("Error creating key context");
	}
	EVP_PKEY *rsa_ptr = nullptr;
	if (EVP_PKEY_keygen_init(rsa_ctx.get()) <= 0 ||
	    EVP_PKEY_CTX_set_rsa_keygen_bits(rsa_ctx.get(), RSA_KEY_LENGTH) <= 0 ||
	    EVP_PKEY_keygen(rsa_ctx.get(), &rsa_ptr) <= 0) {
		throw IOException("Error creating RSA parameters");
	}
	std::unique_ptr<EVP_PKEY, void (*)(EVP_PKEY *)> rsa {rsa_ptr, EVP_PKEY_free};
	std::unique_ptr<OSSL_ENCODER_CTX, void (*)(OSSL_ENCODER_CTX *)> rsa_encoder {
	    OSSL_ENCODER_CTX_new_for_pkey(rsa.get(), OSSL_KEYMGMT_SELECT_PRIVATE_KEY, "PEM", nullptr, nullptr),
	    OSSL_ENCODER_CTX_free};
	if (!rsa_encoder) {
		throw IOException("Error creating encoder context");
	}
	{
		std::unique_ptr<BIO, void (*)(BIO *)> rsa_file {BIO_new_file(private_key_filename.c_str(), "wb"), BIO_free_all};
		if (!rsa_file || !OSSL_ENCODER_to_bio(rsa_encoder.get(), rsa_file.get())) {
			throw IOException("Error writing the private key to " + private_key_filename);
		}
	}
#ifndef _WIN32
	// owner read/write only: the private key must not be readable by other users
	if (chmod(private_key_filename.c_str(), S_IRUSR | S_IWUSR)) {
		unlink(private_key_filename.c_str());
		throw IOException("Error setting permissions on key file " + private_key_filename);
	}
#endif
	std::unique_ptr<X509, void (*)(X509 *)> cert {X509_new(), X509_free};
	ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
	X509_gmtime_adj(X509_get_notBefore(cert.get()), 0);
	X509_gmtime_adj(X509_get_notAfter(cert.get()), DAYS_VALID * 24 * 3600);
	X509_name_st *name = X509_get_subject_name(cert.get());
	const unsigned char common_name[] = "localhost";
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, common_name, -1, -1, 0);
	if (X509_set_issuer_name(cert.get(), name) != 1 || X509_set_pubkey(cert.get(), rsa.get()) != 1 ||
	    X509_sign(cert.get(), rsa.get(), EVP_sha256()) == 0) {
		throw IOException("Error creating certificate");
	}
	std::unique_ptr<BIO, void (*)(BIO *)> cert_file {BIO_new_file(cert_filename.c_str(), "wb"), BIO_free_all};
	if (!cert_file || !PEM_write_bio_X509(cert_file.get(), cert.get())) {
		throw IOException("Error writing the certificate to " + cert_filename);
	}
}

} // namespace tls

} // namespace quack
