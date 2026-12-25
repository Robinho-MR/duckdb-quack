//===----------------------------------------------------------------------===//
// State and helpers shared by the parts of the Quack extension
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb_cpp.hpp"
#include "quack_uri.hpp"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace quack {

using duckdb::cxx::idx_t;

class Server;

//! The extension's state for one database instance: the servers it runs
struct QuackState {
	std::mutex lock;
	std::vector<std::shared_ptr<Server>> servers;
	//! The key of the HMAC that turns a client id into the hash a server shows for it
	std::string server_hmac_key;
};

//! What every function of the extension gets as its user data
struct QuackStateRef {
	std::shared_ptr<QuackState> state;
};

constexpr const char *QUACK_CATALOG_TYPE = "quack";
constexpr const char *QUACK_SECRET_TYPE = "quack";
constexpr idx_t QUACK_PREPARE_INLINE_ROWS_DEFAULT = 2048;
constexpr idx_t QUACK_TARGET_BATCH_BYTES_DEFAULT = 4 * 1024 * 1024;
constexpr idx_t QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT = 256ULL * 1024 * 1024;
//! The timeout of one HTTP request: a FETCH waits on the server for a batch
constexpr int64_t QUACK_HTTP_TIMEOUT_SECONDS = 3600;

std::optional<duckdb::cxx::Value> GetSetting(const duckdb::cxx::Config &config, const char *name);
idx_t GetUBigintSetting(const duckdb::cxx::Config &config, const char *name, idx_t default_value);
bool GetBoolSetting(const duckdb::cxx::Config &config, const char *name, bool default_value);
std::string GetStringSetting(const duckdb::cxx::Config &config, const char *name, const std::string &default_value);

//! A random token of 32 hex digits from OpenSSL's CSPRNG
std::string RandomToken();
//! Lowercase hex of bytes
std::string HexEncode(const unsigned char *data, idx_t size);
//! HMAC-SHA256 of `message` under `key`, as hex
std::string HmacSha256Hex(const std::string &key, const std::string &message);
//! Constant-time comparison of two strings
bool TimingSafeEqual(const std::string &a, const std::string &b);

//! The options a client connects with, from ATTACH or quack_query. A NULL counts as not passed.
struct QuackClientParameters {
	std::optional<std::string> token;
	//! The name of the secret that supplies the token, the certificate pin and the extra HTTP headers
	std::optional<std::string> secret;
	//! Unset means: decide by the address and the certificate pin
	std::optional<bool> disable_ssl;
	std::optional<std::string> ssl_fingerprint;
};

using QuackHeaders = std::vector<std::pair<std::string, std::string>>;

//! The secret that was named, else the one that covers `address` best. The address is the one that was passed,
//! else the one the secret is scoped to, else the default. Shared by quack_serve and the clients, so that they meet.
QuackAddress ResolveQuackSecret(duckdb::cxx::Context &context, const std::optional<QuackAddress> &address,
                                const std::optional<std::string> &token, const std::optional<std::string> &secret_name,
                                std::optional<duckdb::cxx::Secret> &secret);
//! The token that was passed, else the one of the secret; false when there is neither
bool TryResolveToken(const std::optional<std::string> &token, const std::optional<std::string> &secret_name,
                     const std::optional<duckdb::cxx::Secret> &secret, std::string &result);
//! Where and how a client connects, and with which token and extra HTTP headers: what was passed wins, the rest
//! comes from one secret
QuackUri ResolveClientEndpoint(duckdb::cxx::Context &context, const std::optional<QuackAddress> &address,
                               const QuackClientParameters &parameters, std::string &token, QuackHeaders &headers);
std::string GetSecretToken(const duckdb::cxx::Secret &secret);
//! The pinned fingerprint of the secret; empty when it has none
std::string GetSecretFingerprint(const duckdb::cxx::Secret &secret);
//! The EXTRA_HTTP_HEADERS of the secret; empty when it has none
QuackHeaders GetSecretExtraHeaders(const duckdb::cxx::Secret &secret);

//! Registers the table functions, scalar functions, settings, the secret type and the macros
void RegisterQuackFunctions(duckdb::cxx::Extension &extension, duckdb::cxx::Factory &factory,
                            const std::shared_ptr<QuackState> &state);
//! Makes every attached quack database reload its catalog on next use
void ClearQuackCaches(duckdb::cxx::Context &context);
//! Registers the quack virtual catalog
void RegisterQuackCatalog(duckdb::cxx::Extension &extension, duckdb::cxx::Factory &factory,
                          const std::shared_ptr<QuackState> &state);

} // namespace quack
