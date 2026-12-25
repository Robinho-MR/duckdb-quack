#include "quack_http.hpp"

#include "httplib.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <condition_variable>
#include <cstdlib>
#include <deque>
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
			if (!uri.CaCertFile().empty()) {
				client->set_ca_cert_path(uri.CaCertFile().c_str());
			}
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
		auto fs = context.GetFileSystem();
		auto certificate_pem = tls::ReadFile(fs, certificate->cert_file);
		auto private_key_pem = tls::ReadFile(fs, certificate->key_file);
		ssl_fingerprint = tls::CertificateFingerprint(context, certificate->cert_file);
		http::SSLServer::PemMemory pem {};
		pem.cert_pem = certificate_pem.c_str();
		pem.cert_pem_len = certificate_pem.size();
		pem.key_pem = private_key_pem.c_str();
		pem.key_pem_len = private_key_pem.size();
		// so that a failure below is not reported with an error an earlier TLS call left behind on this thread
		ERR_clear_error();
		auto ssl_server = std::make_unique<http::SSLServer>(pem);
		if (!ssl_server->is_valid()) {
			throw IOException("Failed to set up TLS for the DuckDB Quack RPC server from certificate " +
			                  certificate->cert_file + " and key " + certificate->key_file + ": " +
			                  http::tls::error_string(static_cast<uint64_t>(ssl_server->ssl_last_error())));
		}
		tls::AddIntermediates(*static_cast<SSL_CTX *>(ssl_server->tls_context()), certificate->cert_file,
		                      certificate_pem);
		server = std::move(ssl_server);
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

static void GenerateKeys(FileSystem &fs, const std::string &cert_filename, const std::string &private_key_filename);

ServerCertificate GetOrGenerate(Context &context, const std::string &directory_p, bool &generated) {
	auto fs = context.GetFileSystem();
	auto directory = ResolveCertificateDirectory(fs, directory_p);
	ServerCertificate result {JoinPath(directory, CERTIFICATE_FILE), JoinPath(directory, PRIVATE_KEY_FILE)};
	generated = !PairExists(fs, result.cert_file, result.key_file);
	if (generated) {
		GenerateKeys(fs, result.cert_file, result.key_file);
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

//! Releases OpenSSL objects with the function OpenSSL provides for each type
struct OpenSSLDeleter {
	void operator()(EVP_PKEY *key) const {
		EVP_PKEY_free(key);
	}
	void operator()(X509 *certificate) const {
		X509_free(certificate);
	}
	void operator()(X509_NAME *name) const {
		X509_NAME_free(name);
	}
	void operator()(BIO *file) const {
		BIO_free_all(file);
	}
};

template <class T>
using OpenSSLPtr = std::unique_ptr<T, OpenSSLDeleter>;

static constexpr int RSA_KEY_LENGTH = 4096;
static constexpr long CERTIFICATE_DAYS_VALID = 3650;
static constexpr long SECONDS_PER_DAY = 24 * 60 * 60;
static constexpr const char *COMMON_NAME = "localhost";

static void Require(bool succeeded, const std::string &step) {
	if (!succeeded) {
		throw IOException("Failed to generate a certificate: could not " + step);
	}
}

//! The name "CN=localhost": whom the certificate identifies
static OpenSSLPtr<X509_NAME> CreateCertificateName() {
	OpenSSLPtr<X509_NAME> name(X509_NAME_new());
	Require(name != nullptr, "create the certificate name");
	auto added = X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
	                                        reinterpret_cast<const unsigned char *>(COMMON_NAME), -1, -1, 0);
	Require(added == 1, "fill in the certificate name");
	return name;
}

static OpenSSLPtr<X509> CreateSelfSignedCertificate(EVP_PKEY &key) {
	OpenSSLPtr<X509> certificate(X509_new());
	Require(certificate != nullptr, "create the certificate");
	auto cert = certificate.get();
	auto name = CreateCertificateName();
	Require(X509_set_subject_name(cert, name.get()) == 1, "set the certificate subject");
	Require(X509_set_issuer_name(cert, name.get()) == 1, "set the certificate issuer");
	Require(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1, "set the certificate serial number");
	Require(X509_gmtime_adj(X509_getm_notBefore(cert), 0) != nullptr, "set the certificate start date");
	Require(X509_gmtime_adj(X509_getm_notAfter(cert), CERTIFICATE_DAYS_VALID * SECONDS_PER_DAY) != nullptr,
	        "set the certificate expiry date");
	Require(X509_set_pubkey(cert, &key) == 1, "set the certificate public key");
	Require(X509_sign(cert, &key, EVP_sha256()) != 0, "sign the certificate");
	return certificate;
}

static OpenSSLPtr<BIO> CreateMemoryFile() {
	OpenSSLPtr<BIO> file(BIO_new(BIO_s_mem()));
	Require(file != nullptr, "allocate memory");
	return file;
}

static std::string Contents(BIO &memory_file) {
	char *data = nullptr;
	auto size = BIO_get_mem_data(&memory_file, &data);
	return std::string(data, static_cast<size_t>(size));
}

//! The key as PEM text, unencrypted
static std::string ToPem(EVP_PKEY &key) {
	auto file = CreateMemoryFile();
	Require(PEM_write_bio_PrivateKey_traditional(file.get(), &key, nullptr, nullptr, 0, nullptr, nullptr) == 1,
	        "encode the private key");
	return Contents(*file);
}

static std::string ToPem(X509 &certificate) {
	auto file = CreateMemoryFile();
	Require(PEM_write_bio_X509(file.get(), &certificate) == 1, "encode the certificate");
	return Contents(*file);
}

//! Creates a file, which must not exist yet: an existing file is never overwritten
static void WriteNewFile(FileSystem &fs, const std::string &filename, const std::string &contents, bool private_file) {
	std::vector<FileFlags> flags {FileFlags::WRITE, FileFlags::FILE_CREATE_NEW, FileFlags::EXCLUSIVE_CREATE};
	if (private_file) {
		flags.push_back(FileFlags::PRIVATE);
	}
	auto handle = fs.OpenFile(filename, flags);
	idx_t written = 0;
	while (written < contents.size()) {
		auto bytes = handle.Write(contents.data() + written, contents.size() - written);
		if (bytes == 0) {
			throw IOException("Failed to write " + filename);
		}
		written += bytes;
	}
	handle.Sync();
	handle.Close();
}

//! Writes a new RSA private key and a self-signed certificate for it, as PEM files
static void GenerateKeys(FileSystem &fs, const std::string &cert_filename, const std::string &private_key_filename) {
	OpenSSLPtr<EVP_PKEY> key(EVP_RSA_gen(RSA_KEY_LENGTH));
	Require(key != nullptr, "generate an RSA key");
	auto certificate = CreateSelfSignedCertificate(*key);
	WriteNewFile(fs, private_key_filename, ToPem(*key), true);
	WriteNewFile(fs, cert_filename, ToPem(*certificate), false);
}

std::string ReadFile(FileSystem &fs, const std::string &filename) {
	auto handle = fs.OpenFile(filename, {FileFlags::READ});
	std::string contents(handle.Size(), '\0');
	idx_t read = 0;
	while (read < contents.size()) {
		auto bytes = handle.Read(&contents[read], contents.size() - read);
		if (bytes == 0) {
			break;
		}
		read += bytes;
	}
	contents.resize(read);
	return contents;
}

//! The certificates in PEM text, in order. Empty when it holds none, or one that is malformed.
static std::vector<OpenSSLPtr<X509>> ParseCertificates(const std::string &pem) {
	OpenSSLPtr<BIO> file(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
	std::vector<OpenSSLPtr<X509>> certificates;
	ERR_clear_error();
	while (file) {
		OpenSSLPtr<X509> certificate(PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr));
		if (!certificate) {
			break;
		}
		certificates.push_back(std::move(certificate));
	}
	// reading past the last certificate fails with "no start line"; any other failure is a malformed certificate
	auto error = ERR_peek_last_error();
	ERR_clear_error();
	if (ERR_GET_LIB(error) != ERR_LIB_PEM || ERR_GET_REASON(error) != PEM_R_NO_START_LINE) {
		certificates.clear();
	}
	return certificates;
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

std::string CertificateFingerprint(Context &context, const std::string &cert_file) {
	auto fs = context.GetFileSystem();
	auto certificates = ParseCertificates(ReadFile(fs, cert_file));
	if (certificates.empty()) {
		throw IOException("Failed to read a PEM certificate from " + cert_file);
	}
	return Fingerprint(certificates.front().get());
}

void AddIntermediates(ssl_ctx_st &ssl_context, const std::string &cert_file, const std::string &certificate_pem) {
	auto certificates = ParseCertificates(certificate_pem);
	if (certificates.empty()) {
		throw IOException("Failed to read the PEM certificates in " + cert_file);
	}
	// the first certificate is the server's own
	for (idx_t i = 1; i < certificates.size(); i++) {
		if (SSL_CTX_add1_chain_cert(&ssl_context, certificates[i].get()) != 1) {
			throw IOException("Failed to serve with the intermediate certificates in " + cert_file);
		}
	}
}

} // namespace tls

} // namespace quack
