//===----------------------------------------------------------------------===//
// The client side of a Quack connection
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_http.hpp"
#include "quack_log.hpp"
#include "quack_uri.hpp"
#include "quack_wire.hpp"

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace quack {

//! Everything a remote query returned, fetched to the end
struct RemoteResult {
	std::vector<duckdb::cxx::LogicalType> types;
	std::vector<std::string> names;
	std::vector<duckdb::cxx::DataChunk> chunks;
};

//! One session on a Quack server. Requests go over a pool of HTTP connections;
//! a heartbeat keeps the lease.
class ClientConnection {
public:
	//! Opens a session. Takes the token and the pinned fingerprint from a quack
	//! secret when they are not given.
	//! Connects to a resolved endpoint (see ResolveClientEndpoint) with its token and extra HTTP headers
	static std::shared_ptr<ClientConnection> Connect(duckdb::cxx::Context &context, QuackUri uri, std::string token,
	                                                 std::vector<std::pair<std::string, std::string>> headers,
	                                                 std::string client_id, idx_t heartbeat_timeout_seconds);
	ClientConnection(QuackUri uri, std::string connection_id, idx_t heartbeat_timeout_seconds,
	                 std::vector<std::pair<std::string, std::string>> headers, duckdb::cxx::InstanceRef instance);
	~ClientConnection();

	const std::string &ConnectionId() const {
		return connection_id;
	}
	const QuackUri &Uri() const {
		return uri;
	}
	//! Sends a request of this session and returns the response. Throws the error
	//! of an ERROR_RESPONSE. The request is logged through `context`; without
	//! one, into `deferred_log` for the caller to write, or else through a
	//! connection of its own. The chunks of a response need a context.
	Message Request(Message request, duckdb::cxx::Context *context, RequestLogRecord *deferred_log = nullptr);
	//! Runs a query and fetches the whole result
	RemoteResult Query(duckdb::cxx::Context &context, const std::string &sql, QueryUuid uuid = QueryUuid());
	//! Fetches the batches after the PREPARE response of `uuid` until the end,
	//! adding the chunks to `result`
	void FetchRemaining(duckdb::cxx::Context &context, const QueryUuid &uuid,
	                    std::vector<duckdb::cxx::DataChunk> &result);
	//! Best effort: cancels the query of `uuid`
	void Cancel(const QueryUuid &uuid);

	static void ValidateClientId(const std::string &client_id);
	static void ValidateHeartbeatTimeout(uint64_t heartbeat_timeout_seconds);
	//! The client id of an explicit argument, or else of the setting
	//! quack_default_client_id
	static std::string ResolveClientId(duckdb::cxx::Context &context, const std::optional<duckdb::cxx::Value> &value);
	static idx_t ResolveHeartbeatTimeout(duckdb::cxx::Context &context, const std::optional<duckdb::cxx::Value> &value);

private:
	std::unique_ptr<HttpTransport> TakeTransport();
	//! Logs a request made without a context, at database level
	void LogWithoutContext(const RequestLogRecord &record);
	void StoreTransport(std::unique_ptr<HttpTransport> transport);
	void HeartbeatLoop();

	QuackUri uri;
	std::string connection_id;
	idx_t heartbeat_timeout_seconds;
	std::vector<std::pair<std::string, std::string>> headers;
	//! The client's database, for the log rows of the requests made without a
	//! context
	duckdb::cxx::InstanceRef instance;
	std::mutex pool_lock;
	std::vector<std::unique_ptr<HttpTransport>> pool;
	std::atomic<bool> server_invalidated {false};

	std::mutex heartbeat_lock;
	std::condition_variable heartbeat_cv;
	bool stopping = false;
	std::thread heartbeat_thread;
};

//! Decodes the result types of a PREPARE response
std::vector<duckdb::cxx::LogicalType> DecodeTypes(const Message &response);

} // namespace quack
