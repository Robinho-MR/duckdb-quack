//===----------------------------------------------------------------------===//
// State and helpers shared by the parts of the Quack extension
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb_cpp.hpp"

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

//! The quack secret for `name`, or for the path when no name is given. Without a scope match, the one quack secret
//! there is, when `allow_single_secret`.
std::optional<duckdb::cxx::Secret> FindQuackSecret(duckdb::cxx::Context &context,
                                                   const std::optional<std::string> &name, const std::string &path,
                                                   bool allow_single_secret);
std::string GetSecretToken(const duckdb::cxx::Secret &secret);
std::string GetSecretFingerprint(const duckdb::cxx::Secret &secret);
//! The one endpoint a secret is scoped to, if any
std::optional<std::string> GetSecretEndpoint(const duckdb::cxx::Secret &secret);

//! Registers the table functions, scalar functions, settings, the secret type and the macros
void RegisterQuackFunctions(duckdb::cxx::Extension &extension, duckdb::cxx::Factory &factory,
                            const std::shared_ptr<QuackState> &state);
//! Makes every attached quack database reload its catalog on next use
void ClearQuackCaches(duckdb::cxx::Context &context);
//! Registers the quack virtual catalog
void RegisterQuackCatalog(duckdb::cxx::Extension &extension, duckdb::cxx::Factory &factory,
                          const std::shared_ptr<QuackState> &state);

} // namespace quack
