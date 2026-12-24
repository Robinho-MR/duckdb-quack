//===----------------------------------------------------------------------===//
// The server side of the Quack protocol
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_common.hpp"
#include "quack_http.hpp"
#include "quack_uri.hpp"
#include "quack_wire.hpp"

#include <chrono>
#include <condition_variable>
#include <map>
#include <set>
#include <thread>
#include <unordered_map>

namespace quack {

struct RequestLogRecord;

//! The rows a client streams into a statement of its session, read by
//! scan_data_from_quack_client
struct ClientDataStream {
	explicit ClientDataStream(idx_t budget_bytes) : budget_bytes(budget_bytes) {
	}
	std::mutex lock;
	std::condition_variable cv;
	//! The batches that arrived and were not read yet, by their dense index (from
	//! 1)
	std::map<uint64_t, std::vector<duckdb::cxx::DataChunk>> batches;
	std::map<uint64_t, idx_t> batch_bytes;
	std::set<uint64_t> received;
	uint64_t next_index = 1;
	std::optional<uint64_t> total_batches;
	std::string error;
	idx_t buffered_bytes = 0;
	idx_t budget_bytes;

	void Fail(const std::string &message);
	//! Adds a batch; a duplicate index is dropped. Waits while over budget,
	//! unless the reader needs this batch.
	void Push(uint64_t index, std::vector<duckdb::cxx::DataChunk> chunks, idx_t bytes);
	void Finish(uint64_t total);
};

//! The result of the statement that runs for a session, cut into batches that
//! the FETCH requests take
struct ResultStream {
	std::mutex lock;
	std::condition_variable cv;
	bool bound = false;
	bool finished = false;
	bool aborted = false;
	std::optional<Message> error;
	std::vector<std::string> types;
	std::vector<std::string> names;
	struct Batch {
		std::vector<std::string> chunks;
		idx_t rows = 0;
		idx_t bytes = 0;
	};
	//! Produced batches by dense index (from 1) that were not acknowledged yet
	std::map<uint64_t, Batch> batches;
	uint64_t produced = 0;
	uint64_t prepare_batches = 0;
	idx_t buffered_bytes = 0;
	idx_t budget_bytes = 0;
	//! For the result cache: keep the batches the client has, instead of dropping
	//! them, until it acknowledges them
	bool retain_all = false;
	std::map<uint64_t, Batch> retained;
	idx_t retained_rows = 0;

	//! Drops a batch the client has, or keeps it for the cache. Requires `lock`.
	void Release(std::map<uint64_t, Batch>::iterator entry);
	//! Stops retaining and drops what is retained. Requires `lock`.
	void DropRetention();
};

//! The result a session keeps for a reconnect until the client acknowledges it,
//! with quack_enable_reconnects
struct ResultCache {
	QueryUuid uuid;
	std::shared_ptr<ResultStream> stream;
	idx_t retained_rows = 0;
	//! Anchors the quack_result_ttl expiry
	std::chrono::steady_clock::time_point last_served_at;
};

enum class QueryState : uint8_t { IDLE, ACTIVE, FINISHED, CANCELLED };

struct Session {
	Session(std::string id, duckdb::cxx::Connection connection, idx_t heartbeat_timeout_seconds,
	        std::string client_id_hash);
	~Session();

	std::string id;
	duckdb::cxx::Connection connection;
	std::string client_id_hash;
	idx_t heartbeat_timeout_seconds;

	std::mutex lease_lock;
	std::chrono::steady_clock::time_point lease_renewed_at;
	bool lease_expired = false;
	//! Renews the lease unless it expired already
	bool TryRenewLease();

	std::mutex lock;
	std::shared_ptr<ResultStream> stream;
	QueryUuid query_uuid;
	std::thread thread;
	std::optional<Message> abort_error;
	std::string sql_query;
	std::atomic<QueryState> query_state {QueryState::IDLE};
	int64_t query_started_at_us = 0;
	std::map<std::string, std::shared_ptr<ClientDataStream>> client_streams;
	std::optional<ResultCache> cache;

	//! Stops the statement that runs and joins its thread
	void AbortStatement(const std::string &reason);
};

struct ConnectionSnapshot {
	std::string connection_id;
	std::string client_id_hash;
	std::string sql_query;
	QueryState query_state;
	int64_t query_started_at_us;
	std::optional<idx_t> cached_rows;
};

class Server {
public:
	Server(duckdb::cxx::Context &context, QuackUri uri, std::string token, std::string cert_file, std::string key_file,
	       std::shared_ptr<QuackState> state);
	~Server();

	const QuackUri &ListenUri() const {
		return uri;
	}
	const std::string &Token() const {
		return token;
	}
	const std::string &SslFingerprint() const;
	void StopAccepting();
	void Close();
	idx_t ActiveConnectionCount();
	std::vector<ConnectionSnapshot> Snapshot();

	//! The session of the statement that runs on this thread, if it runs for a
	//! Quack client
	static Session *CurrentSession();

private:
	std::string Handle(const std::string &body, const std::string &client_address);
	Message Dispatch(const std::string &body, RequestLogRecord *record);
	Message HandleConnect(Message &request);
	Message HandlePrepare(Session &session, Message &request);
	Message HandleFetch(Session &session, Message &request);
	Message HandleSendData(Session &session, Message &request);
	std::shared_ptr<Session> GetSession(const std::string &id);
	//! Updates the cache of a stream after it served, and drops it when it grew
	//! past quack_cache_max_rows
	void SyncCache(Session &session, ResultStream &stream);
	//! Drops the caches idle for longer than quack_result_ttl, and stops their
	//! queries if those still run
	void SweepExpiredCaches();
	//! Runs `sql` with one VARCHAR parameter per argument and returns the first
	//! value
	std::optional<duckdb::cxx::Value> EvaluateCallback(const std::string &function,
	                                                   const std::vector<std::string> &args, std::string &error);
	//! Whether the database this server serves has been invalidated, so that it
	//! answers no request any more
	bool InstanceInvalidated();

	duckdb::cxx::InstanceRef instance;
	//! Makes what the requests carry: chunks and values
	duckdb::cxx::Connection control;
	QuackUri uri;
	std::string token;
	std::shared_ptr<QuackState> state;
	std::mutex sessions_lock;
	std::unordered_map<std::string, std::shared_ptr<Session>> sessions;
	std::unique_ptr<HttpServer> http;
};

} // namespace quack
