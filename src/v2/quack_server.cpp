#include "quack_server.hpp"

#include "quack_error_codes.hpp"
#include "quack_log.hpp"

#include <algorithm>
#include <random>

namespace quack {

using namespace duckdb::cxx;

static thread_local Session *current_session = nullptr;

Session *Server::CurrentSession() {
	return current_session;
}

static int64_t NowMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//===--------------------------------------------------------------------===//
// Client data streams
//===--------------------------------------------------------------------===//
void ClientDataStream::Fail(const std::string &message) {
	{
		std::lock_guard<std::mutex> guard(lock);
		if (error.empty()) {
			error = message;
		}
	}
	cv.notify_all();
}

void ClientDataStream::Push(uint64_t index, std::vector<DataChunk> chunks, idx_t bytes) {
	std::unique_lock<std::mutex> guard(lock);
	if (!received.insert(index).second) {
		// a retry of a batch that arrived already
		return;
	}
	// the reader can only go on with the next batch: taking it never waits
	cv.wait(guard, [&] {
		return budget_bytes == 0 || buffered_bytes < budget_bytes || index == next_index || !error.empty();
	});
	if (!error.empty()) {
		return;
	}
	buffered_bytes += bytes;
	batch_bytes[index] = bytes;
	batches.emplace(index, std::move(chunks));
	guard.unlock();
	cv.notify_all();
}

void ClientDataStream::Finish(uint64_t total) {
	{
		std::lock_guard<std::mutex> guard(lock);
		if (total_batches && *total_batches != total) {
			error = "The client data stream was closed twice with different batch counts";
		} else {
			total_batches = total;
			if (!received.empty() && *received.rbegin() > total) {
				error = "The client data stream holds a batch beyond its announced "
				        "count of " +
				        std::to_string(total);
			} else if (received.size() < total) {
				error = "Quack stream ended with " + std::to_string(received.size()) + " of " + std::to_string(total) +
				        " batches received";
			}
		}
	}
	cv.notify_all();
}

//===--------------------------------------------------------------------===//
// Result streams
//===--------------------------------------------------------------------===//
void ResultStream::Release(std::map<uint64_t, Batch>::iterator entry) {
	buffered_bytes -= entry->second.bytes;
	if (retain_all) {
		retained_rows += entry->second.rows;
		retained.emplace(entry->first, std::move(entry->second));
	}
	batches.erase(entry);
}

void ResultStream::DropRetention() {
	retain_all = false;
	retained.clear();
	retained_rows = 0;
}

//===--------------------------------------------------------------------===//
// Sessions
//===--------------------------------------------------------------------===//
Session::Session(std::string id_p, Connection connection_p, idx_t heartbeat_timeout_seconds_p,
                 std::string client_id_hash_p)
    : id(std::move(id_p)), connection(std::move(connection_p)), client_id_hash(std::move(client_id_hash_p)),
      heartbeat_timeout_seconds(heartbeat_timeout_seconds_p), lease_renewed_at(std::chrono::steady_clock::now()) {
}

Session::~Session() {
	AbortStatement("the connection was closed");
}

bool Session::TryRenewLease() {
	std::lock_guard<std::mutex> guard(lease_lock);
	auto now = std::chrono::steady_clock::now();
	if (!lease_expired && now - lease_renewed_at > std::chrono::seconds(heartbeat_timeout_seconds)) {
		lease_expired = true;
	}
	if (lease_expired) {
		return false;
	}
	lease_renewed_at = now;
	return true;
}

void Session::AbortStatement(const std::string &reason) {
	std::shared_ptr<ResultStream> old_stream;
	std::thread old_thread;
	std::map<std::string, std::shared_ptr<ClientDataStream>> streams;
	{
		std::lock_guard<std::mutex> guard(lock);
		old_stream = stream;
		old_thread = std::move(thread);
		streams = client_streams;
	}
	if (old_stream) {
		{
			std::lock_guard<std::mutex> guard(old_stream->lock);
			old_stream->aborted = true;
			if (!old_stream->error && !old_stream->finished) {
				old_stream->error = Message::Error("Interrupted: " + reason, "INTERRUPT");
			}
		}
		old_stream->cv.notify_all();
	}
	for (auto &entry : streams) {
		entry.second->Fail("Interrupted: " + reason);
	}
	if (old_thread.joinable()) {
		connection.Interrupt();
		old_thread.join();
	}
	std::lock_guard<std::mutex> guard(lock);
	if (stream == old_stream) {
		if (old_stream) {
			std::lock_guard<std::mutex> stream_guard(old_stream->lock);
			if (old_stream->error) {
				abort_error = old_stream->error;
			}
		}
		stream.reset();
	}
}

//! Runs the statements of a PREPARE and cuts the rows of the last one into
//! batches
static void DriveQuery(Session &session, std::shared_ptr<ResultStream> stream, std::string sql,
                       idx_t target_batch_bytes) {
	current_session = &session;
	std::string end_message = "The statement reading the client data stream ended";
	try {
		auto iterator = session.connection.ParseSQL(sql);
		std::vector<SqlStatement> statements;
		while (auto statement = iterator.Next()) {
			statements.push_back(std::move(statement));
		}
		if (statements.empty()) {
			throw InvalidInputException("No statement to prepare");
		}
		// the first statement that returns rows is the result, as DuckDB does for a
		// chain of statements; without one, the result of the last statement
		std::optional<QueryResult> result;
		std::optional<DataChunk> first;
		idx_t result_index = 0;
		for (; result_index < statements.size(); result_index++) {
			auto current = session.connection.Execute(statements[result_index]);
			std::optional<DataChunk> current_first;
			std::optional<ResultType> type;
			try {
				type = current.GetResultType();
			} catch (Exception &ex) {
				if (ex.GetCode() != DUCKDB_V2_ERROR_INPUT_METADATA_DEFERRED) {
					throw;
				}
				current_first = current.FetchChunk();
				type = current.GetResultType();
			}
			if (*type == ResultType::QUERY_RESULT || result_index + 1 == statements.size()) {
				result = std::move(current);
				first = std::move(current_first);
				break;
			}
			current.Drain();
		}
		auto schema = result->GetSchema();
		if (schema.GetFieldCount() == 0) {
			throw InvalidInputException("Query did not return any columns");
		}
		{
			std::lock_guard<std::mutex> guard(stream->lock);
			for (idx_t i = 0; i < schema.GetFieldCount(); i++) {
				stream->types.push_back(schema.GetFieldType(i).Serialize(WIRE_STORAGE_VERSION));
				stream->names.emplace_back(schema.GetFieldName(i));
			}
			stream->bound = true;
		}
		stream->cv.notify_all();
		ResultStream::Batch batch;
		auto publish = [&]() {
			std::unique_lock<std::mutex> guard(stream->lock);
			stream->cv.wait(guard, [&] {
				return stream->aborted || stream->budget_bytes == 0 || stream->buffered_bytes < stream->budget_bytes;
			});
			if (stream->aborted) {
				throw InterruptException("Interrupted: the query was aborted");
			}
			stream->buffered_bytes += batch.bytes;
			stream->batches.emplace(++stream->produced, std::move(batch));
			batch = ResultStream::Batch();
			guard.unlock();
			stream->cv.notify_all();
		};
		while (true) {
			DataChunk chunk = first ? std::move(*first) : result->FetchChunk();
			first.reset();
			if (!chunk || chunk.GetRowCount() == 0) {
				break;
			}
			auto serialized = chunk.Serialize(WIRE_STORAGE_VERSION);
			batch.rows += chunk.GetRowCount();
			batch.bytes += serialized.size();
			batch.chunks.push_back(std::move(serialized));
			if (batch.bytes >= target_batch_bytes) {
				publish();
			}
		}
		if (!batch.chunks.empty()) {
			publish();
		}
		result.reset();
		for (result_index++; result_index < statements.size(); result_index++) {
			session.connection.Execute(statements[result_index]).Drain();
		}
		{
			std::lock_guard<std::mutex> guard(stream->lock);
			stream->finished = true;
		}
	} catch (std::exception &ex) {
		end_message = ex.what();
		std::lock_guard<std::mutex> guard(stream->lock);
		if (!stream->error) {
			stream->error = ErrorFromException(ex);
		}
	}
	stream->cv.notify_all();
	std::map<std::string, std::shared_ptr<ClientDataStream>> streams;
	{
		// the streams stay registered until the next statement, so that the
		// client's later sends get the error
		std::lock_guard<std::mutex> guard(session.lock);
		streams = session.client_streams;
		auto expected = QueryState::ACTIVE;
		session.query_state.compare_exchange_strong(expected, QueryState::FINISHED);
	}
	for (auto &entry : streams) {
		entry.second->Fail(end_message);
	}
	current_session = nullptr;
}

//===--------------------------------------------------------------------===//
// Server
//===--------------------------------------------------------------------===//
Server::Server(Context &context, QuackUri uri_p, std::string token_p, const ServerTlsConfig &tls,
               std::shared_ptr<QuackState> state_p)
    : instance(context.GetInstanceRef()), control(instance.Connect()), uri(std::move(uri_p)), token(std::move(token_p)),
      state(std::move(state_p)) {
	auto &config = context.GetConfig();
	auto max_connections = GetUBigintSetting(config, "quack_server_max_connections", 1024);
	auto keep_alive = GetUBigintSetting(config, "quack_server_keep_alive_timeout", 300);
	std::optional<ServerCertificate> certificate;
	if (tls.Enabled()) {
		certificate = tls::Resolve(context, tls);
	}
	http = std::make_unique<HttpServer>(
	    context, uri, certificate, max_connections, keep_alive,
	    [this](const std::string &body, const std::string &address) { return Handle(body, address); });
}

Server::~Server() {
	try {
		Close();
	} catch (...) {
	}
	std::unordered_map<std::string, std::shared_ptr<Session>> to_close;
	{
		std::lock_guard<std::mutex> guard(sessions_lock);
		to_close = std::move(sessions);
		sessions.clear();
	}
	to_close.clear();
}

const std::string &Server::SslFingerprint() const {
	return http->SslFingerprint();
}

void Server::StopAccepting() {
	http->StopAccepting();
}

void Server::Close() {
	http->Close();
}

idx_t Server::ActiveConnectionCount() {
	std::lock_guard<std::mutex> guard(sessions_lock);
	return sessions.size();
}

std::vector<ConnectionSnapshot> Server::Snapshot() {
	std::vector<std::shared_ptr<Session>> list;
	{
		std::lock_guard<std::mutex> guard(sessions_lock);
		for (auto &entry : sessions) {
			list.push_back(entry.second);
		}
	}
	std::vector<ConnectionSnapshot> result;
	for (auto &session : list) {
		std::lock_guard<std::mutex> guard(session->lock);
		std::optional<idx_t> cached_rows;
		if (session->cache) {
			cached_rows = session->cache->retained_rows;
		}
		result.push_back(ConnectionSnapshot {session->id, session->client_id_hash, session->sql_query,
		                                     session->query_state.load(), session->query_started_at_us, cached_rows});
	}
	std::sort(result.begin(), result.end(), [](const ConnectionSnapshot &a, const ConnectionSnapshot &b) {
		return a.connection_id < b.connection_id;
	});
	return result;
}

std::shared_ptr<Session> Server::GetSession(const std::string &id) {
	std::lock_guard<std::mutex> guard(sessions_lock);
	auto entry = sessions.find(id);
	return entry == sessions.end() ? nullptr : entry->second;
}

//! A global setting of the instance; `default_value` when it has none or the
//! instance is closed
static uint64_t InstanceUBigintSetting(const InstanceRef &instance, const char *name, uint64_t default_value) {
	try {
		auto setting = instance.GetSetting(name);
		if (setting && !setting->IsNull()) {
			return setting->Get<uint64_t>();
		}
	} catch (...) {
	}
	return default_value;
}

//! Whether a global boolean setting of the instance is on
static bool InstanceBoolSetting(const InstanceRef &instance, const char *name) {
	try {
		auto setting = instance.GetSetting(name);
		return setting && !setting->IsNull() && setting->Get<bool>();
	} catch (...) {
		return false;
	}
}

void Server::SyncCache(Session &session, ResultStream &stream) {
	std::lock_guard<std::mutex> guard(session.lock);
	if (!session.cache || session.cache->stream.get() != &stream) {
		return;
	}
	// the global setting: the session's connection may be running its statement
	// on another thread
	auto max_rows = InstanceUBigintSetting(instance, "quack_cache_max_rows", 100000);
	std::lock_guard<std::mutex> stream_guard(stream.lock);
	if (max_rows != 0 && stream.retained_rows > max_rows) {
		// too large to keep for a reconnect: the acks release the batches again
		stream.DropRetention();
		session.cache.reset();
		return;
	}
	session.cache->retained_rows = stream.retained_rows;
	session.cache->last_served_at = std::chrono::steady_clock::now();
}

void Server::SweepExpiredCaches() {
	std::vector<std::shared_ptr<Session>> list;
	{
		std::lock_guard<std::mutex> guard(sessions_lock);
		for (auto &entry : sessions) {
			list.push_back(entry.second);
		}
	}
	if (list.empty()) {
		return;
	}
	auto ttl_seconds = InstanceUBigintSetting(instance, "quack_result_ttl", 0);
	if (ttl_seconds == 0) {
		return;
	}
	// saturates: a TTL beyond the range of the clock never expires
	constexpr uint64_t MAX_TTL_SECONDS = 1000000000000ULL;
	if (ttl_seconds >= MAX_TTL_SECONDS) {
		return;
	}
	auto now = std::chrono::steady_clock::now();
	auto ttl = std::chrono::seconds(static_cast<int64_t>(ttl_seconds));
	std::vector<std::shared_ptr<Session>> abandoned;
	for (auto &session : list) {
		std::unique_lock<std::mutex> guard(session->lock, std::try_to_lock);
		if (!guard.owns_lock()) {
			// a handler is busy with the session: the next sweep looks again
			continue;
		}
		if (!session->cache || now - session->cache->last_served_at <= ttl) {
			continue;
		}
		auto cached = std::move(session->cache->stream);
		session->cache.reset();
		if (!cached) {
			continue;
		}
		std::lock_guard<std::mutex> stream_guard(cached->lock);
		cached->DropRetention();
		if (cached == session->stream && !(cached->finished && cached->batches.empty())) {
			// the client walked away from a result it did not read: a later FETCH
			// gets this error
			if (!cached->error) {
				cached->error = Message::Error("Interrupted: Query was interrupted", "INTERRUPT");
			}
			session->query_state = QueryState::CANCELLED;
			abandoned.push_back(session);
		}
	}
	for (auto &session : abandoned) {
		// releases the query, which joins its thread: outside the locks
		session->AbortStatement("Query was interrupted");
	}
}

std::string Server::Handle(const std::string &body, const std::string &client_address) {
	// every request gets a log row, also one turned away early or one that fails
	// to decode
	bool should_log = QuackLoggingEnabled(instance);
	auto start = should_log ? QuackNowMillis() : 0;
	RequestLogRecord record;
	Message response;
	try {
		response = Dispatch(body, should_log ? &record : nullptr);
	} catch (std::exception &ex) {
		response = ErrorFromException(ex);
	} catch (...) {
		response = Message::Error("Unknown error while handling request");
	}
	if (response.type == MessageType::ERROR_RESPONSE && response.exception_type == "FATAL") {
		// only a fatal error invalidates a database, and one scoped to an
		// attached database leaves this one usable: ask the database whether
		// it has been invalidated
		response.must_invalidate = InstanceInvalidated();
	}
	if (should_log) {
		record.duration_ms = QuackNowMillis() - start;
		record.response_type = response.type;
		if (response.type == MessageType::ERROR_RESPONSE) {
			record.error = response.error_message;
		}
		record.client_address = client_address;
		WriteQuackLog(instance, control.GetFactory(), record);
	}
	return EncodeMessage(response);
}

bool Server::InstanceInvalidated() {
	try {
		auto connection = instance.Connect();
		connection.Execute("SELECT 1").Drain();
		return false;
	} catch (...) {
		// an invalidated database refuses every query
		return true;
	}
}

std::optional<Value> Server::EvaluateCallback(const std::string &function, const std::vector<std::string> &args,
                                              std::string &error) {
	try {
		auto connection = instance.Connect();
		std::string sql = "SELECT " + function + "(";
		std::vector<Value> values;
		for (idx_t i = 0; i < args.size(); i++) {
			sql += (i == 0 ? "?" : ", ?");
			values.push_back(Value::Create(connection.GetFactory(), varchar_t(args[i])));
		}
		sql += ")";
		auto statement = connection.ParseSQL(sql).Next();
		auto result = connection.Execute(statement, values);
		auto chunk = result.FetchChunk();
		if (!chunk || chunk.GetRowCount() == 0) {
			return std::nullopt;
		}
		return chunk.GetVector(0).GetValue(0);
	} catch (std::exception &ex) {
		error = ex.what();
		return std::nullopt;
	}
}

static bool Denied(const std::optional<Value> &value) {
	if (!value || value->IsNull()) {
		return true;
	}
	if (value->GetLogicalType().GetTypeId() == LogicalTypeId::BOOLEAN) {
		return !value->Get<bool>();
	}
	return false;
}

static Message CallbackFailure(const std::string &check, const std::string &error) {
	if (error.empty()) {
		return Message::Error(check + " failed");
	}
	return Message::Error(check + " callback failed: " + error);
}

Message Server::Dispatch(const std::string &body, RequestLogRecord *record) {
	SweepExpiredCaches();
	auto request = DecodeMessage(body, &control.GetFactory());
	if (record) {
		record->message_type = request.type;
		record->connection_id = request.connection_id;
		record->client_query_id = request.client_query_id;
	}
	switch (request.type) {
	case MessageType::CONNECTION_REQUEST:
		return HandleConnect(request);
	case MessageType::PREPARE_REQUEST:
	case MessageType::FETCH_REQUEST:
	case MessageType::SEND_DATA_REQUEST:
	case MessageType::DISCONNECT_MESSAGE:
	case MessageType::CANCEL_REQUEST:
	case MessageType::ACKNOWLEDGEMENT:
	case MessageType::HEARTBEAT_REQUEST:
		break;
	default:
		return Message::Error("Unsupported message type for server");
	}
	auto session = GetSession(request.connection_id);
	if (!session) {
		return Message::Error("Invalid connection id");
	}
	if (record) {
		record->client_id_hash = session->client_id_hash;
		if (request.type == MessageType::PREPARE_REQUEST) {
			record->query = request.sql_query;
		}
	}
	if (!session->TryRenewLease()) {
		{
			std::lock_guard<std::mutex> guard(sessions_lock);
			sessions.erase(session->id);
		}
		return Message::Error("Connection heartbeat lease expired");
	}
	switch (request.type) {
	case MessageType::PREPARE_REQUEST:
		return HandlePrepare(*session, request);
	case MessageType::FETCH_REQUEST:
		return HandleFetch(*session, request);
	case MessageType::SEND_DATA_REQUEST:
		return HandleSendData(*session, request);
	case MessageType::DISCONNECT_MESSAGE: {
		std::shared_ptr<Session> removed;
		{
			std::lock_guard<std::mutex> guard(sessions_lock);
			auto entry = sessions.find(session->id);
			if (entry == sessions.end()) {
				return Message::Error("Connection does not exist / already disconnected");
			}
			removed = entry->second;
			sessions.erase(entry);
		}
		session.reset();
		// the last reference closes the session: off this thread, its statement may
		// take a while to stop
		std::thread([doomed = std::move(removed)]() mutable { doomed.reset(); }).detach();
		return Message(MessageType::SUCCESS_RESPONSE);
	}
	case MessageType::CANCEL_REQUEST: {
		QueryUuid active;
		{
			std::lock_guard<std::mutex> guard(session->lock);
			active = session->query_uuid;
		}
		if (!request.query_uuid.IsZero() && request.query_uuid != active) {
			return Message::Error("Attempted to cancel a different query with id '" + request.query_uuid.ToString() +
			                      "' instead of '" + active.ToString() + "'");
		}
		session->AbortStatement("query was cancelled");
		session->query_state = QueryState::CANCELLED;
		std::lock_guard<std::mutex> guard(session->lock);
		session->cache.reset();
		return Message(MessageType::SUCCESS_RESPONSE);
	}
	case MessageType::ACKNOWLEDGEMENT: {
		std::shared_ptr<ResultStream> cached;
		{
			std::lock_guard<std::mutex> guard(session->lock);
			if (!session->cache) {
				// nothing retained: acknowledging is a no-op
				return Message(MessageType::SUCCESS_RESPONSE);
			}
			if (session->cache->uuid != request.query_uuid) {
				return Message::Error("Attempted to acknowledge a different query with id '" +
				                      request.query_uuid.ToString() + "' instead of '" +
				                      session->cache->uuid.ToString() + "'");
			}
			cached = std::move(session->cache->stream);
			session->cache.reset();
		}
		if (cached) {
			std::lock_guard<std::mutex> guard(cached->lock);
			cached->DropRetention();
		}
		return Message(MessageType::SUCCESS_RESPONSE);
	}
	case MessageType::HEARTBEAT_REQUEST:
	default:
		return Message(MessageType::SUCCESS_RESPONSE);
	}
}

Message Server::HandleConnect(Message &request) {
	if (request.min_supported_quack_version > QUACK_VERSION || request.max_supported_quack_version < QUACK_VERSION) {
		return Message::Error("Unsupported Quack version - server only supports version " +
		                      std::to_string(QUACK_VERSION) + " of quack");
	}
	auto timeout = request.heartbeat_timeout_seconds;
	if (timeout == 0 || timeout > MAX_HEARTBEAT_TIMEOUT_SECONDS) {
		return Message::Error("heartbeat_timeout out of range - must be between 1 and " +
		                      std::to_string(MAX_HEARTBEAT_TIMEOUT_SECONDS) + " seconds");
	}
	{
		// drop the sessions whose lease ran out
		std::vector<std::shared_ptr<Session>> expired;
		std::lock_guard<std::mutex> guard(sessions_lock);
		for (auto it = sessions.begin(); it != sessions.end();) {
			std::lock_guard<std::mutex> lease_guard(it->second->lease_lock);
			if (std::chrono::steady_clock::now() - it->second->lease_renewed_at >
			    std::chrono::seconds(it->second->heartbeat_timeout_seconds)) {
				expired.push_back(it->second);
				it = sessions.erase(it);
			} else {
				++it;
			}
		}
		if (!expired.empty()) {
			std::thread([doomed = std::move(expired)]() mutable { doomed.clear(); }).detach();
		}
	}
	auto connection_id = RandomToken();
	auto setting = GetSetting(control.GetConfig(), "quack_authentication_function");
	auto function = setting && !setting->IsNull() ? setting->ToText() : std::string("quack_check_token");
	std::string error;
	auto auth = EvaluateCallback(function, {connection_id, request.auth_string, token}, error);
	if (Denied(auth)) {
		return CallbackFailure("Authentication", error);
	}
	std::string client_id_hash;
	if (!request.client_id.empty()) {
		client_id_hash = HmacSha256Hex(state->server_hmac_key, request.client_id);
	}
	auto session = std::make_shared<Session>(connection_id, instance.Connect(), timeout, client_id_hash);
	{
		std::lock_guard<std::mutex> guard(sessions_lock);
		sessions.emplace(connection_id, std::move(session));
	}
	Message response(MessageType::CONNECTION_RESPONSE, connection_id);
	response.heartbeat_timeout_seconds = timeout;
	response.quack_version = QUACK_VERSION;
	response.server_platform = "duckdb-cxx";
	return response;
}

Message Server::HandlePrepare(Session &session, Message &request) {
	auto setting = GetSetting(control.GetConfig(), "quack_authorization_function");
	auto function = setting && !setting->IsNull() ? setting->ToText() : std::string("quack_nop_authorization");
	std::string error;
	auto authz = EvaluateCallback(function, {session.id, request.sql_query}, error);
	if (Denied(authz)) {
		return CallbackFailure("Authorization", error);
	}
	auto sql = authz->GetLogicalType().GetTypeId() == LogicalTypeId::VARCHAR ? authz->ToText() : request.sql_query;

	session.AbortStatement("superseded by a new query");
	auto &config = session.connection.GetConfig();
	// internal catalog traffic carries uuid 0: it must not displace the client's
	// retained result
	bool client_query = !request.query_uuid.IsZero();
	auto stream = std::make_shared<ResultStream>();
	stream->retain_all = client_query && InstanceBoolSetting(instance, "quack_enable_reconnects");
	stream->budget_bytes =
	    GetUBigintSetting(config, "quack_server_stream_buffer_bytes", QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT);
	auto target_batch_bytes = GetUBigintSetting(config, "quack_target_batch_bytes", QUACK_TARGET_BATCH_BYTES_DEFAULT);
	{
		std::lock_guard<std::mutex> guard(session.lock);
		session.stream = stream;
		if (client_query) {
			// a new client query displaces the retained one, also when caching is off
			// now
			session.cache.reset();
		}
		session.query_uuid = request.query_uuid;
		session.abort_error.reset();
		session.client_streams.clear();
		session.sql_query = request.sql_query;
		session.query_state = QueryState::ACTIVE;
		session.query_started_at_us = NowMicros();
		session.thread = std::thread(DriveQuery, std::ref(session), stream, sql, target_batch_bytes);
	}
	auto max_inline_rows =
	    request.inline_rows ? *request.inline_rows
	                        : GetUBigintSetting(config, "quack_prepare_inline_rows", QUACK_PREPARE_INLINE_ROWS_DEFAULT);
	Message response(MessageType::PREPARE_RESPONSE);
	response.query_uuid = request.query_uuid;
	std::unique_lock<std::mutex> guard(stream->lock);
	stream->cv.wait(guard, [&] { return stream->bound || stream->error; });
	if (!stream->bound) {
		auto failure = *stream->error;
		guard.unlock();
		session.AbortStatement("query failed");
		session.query_state = QueryState::CANCELLED;
		return failure;
	}
	response.result_types = stream->types;
	response.result_names = stream->names;
	idx_t inline_rows = 0;
	uint64_t consumed = 0;
	while (inline_rows < max_inline_rows) {
		stream->cv.wait(guard, [&] {
			return stream->batches.count(consumed + 1) || stream->finished || stream->error.has_value();
		});
		auto entry = stream->batches.find(consumed + 1);
		if (entry != stream->batches.end()) {
			consumed++;
			inline_rows += entry->second.rows;
			if (stream->retain_all) {
				response.chunks.insert(response.chunks.end(), entry->second.chunks.begin(), entry->second.chunks.end());
			} else {
				for (auto &chunk : entry->second.chunks) {
					response.chunks.push_back(std::move(chunk));
				}
			}
			stream->Release(entry);
			stream->cv.notify_all();
			continue;
		}
		if (stream->error) {
			auto failure = *stream->error;
			guard.unlock();
			session.AbortStatement("query failed");
			session.query_state = QueryState::CANCELLED;
			return failure;
		}
		break;
	}
	stream->prepare_batches = consumed;
	response.needs_more_fetch = !(stream->finished && stream->produced == consumed) || stream->error.has_value();
	bool retain = stream->retain_all;
	guard.unlock();
	if (retain) {
		// made for every cached client query, also one without rows: it then
		// reports 0, not "nothing cached"
		{
			std::lock_guard<std::mutex> session_guard(session.lock);
			if (session.stream == stream) {
				session.cache = ResultCache {request.query_uuid, stream, 0, std::chrono::steady_clock::now()};
			}
		}
		SyncCache(session, *stream);
	}
	return response;
}

Message Server::HandleFetch(Session &session, Message &request) {
	std::shared_ptr<ResultStream> stream;
	QueryUuid uuid;
	std::optional<Message> abort_error;
	{
		std::lock_guard<std::mutex> guard(session.lock);
		stream = session.stream;
		uuid = session.query_uuid;
		abort_error = session.abort_error;
	}
	if (!stream && uuid == request.query_uuid && abort_error) {
		return *abort_error;
	}
	if (!stream || uuid != request.query_uuid) {
		return Message::Error("Result has been closed");
	}
	if (request.fetch_batch_index == 0) {
		return Message::Error("FETCH_REQUEST is missing its batch index");
	}
	std::unique_lock<std::mutex> guard(stream->lock);
	auto dense_index = request.fetch_batch_index + stream->prepare_batches;
	auto dense_ack = request.ack_index + stream->prepare_batches;
	// the client has the batches up to the ack and does not ask for them again
	while (!stream->batches.empty() && stream->batches.begin()->first <= dense_ack) {
		stream->Release(stream->batches.begin());
	}
	stream->cv.notify_all();
	Message response(MessageType::FETCH_RESPONSE);
	auto retained = stream->retained.find(dense_index);
	if (retained != stream->retained.end()) {
		// a retry of a batch the cache keeps
		response.chunks = retained->second.chunks;
		response.batch_index = request.fetch_batch_index;
		guard.unlock();
		SyncCache(session, *stream);
		return response;
	}
	stream->cv.wait(
	    guard, [&] { return stream->batches.count(dense_index) || stream->finished || stream->error.has_value(); });
	auto entry = stream->batches.find(dense_index);
	if (entry != stream->batches.end()) {
		// kept until acknowledged, so that a retry gets the same batch
		response.chunks = entry->second.chunks;
		response.batch_index = request.fetch_batch_index;
		guard.unlock();
		SyncCache(session, *stream);
		return response;
	}
	if (stream->error) {
		auto failure = *stream->error;
		guard.unlock();
		std::lock_guard<std::mutex> session_guard(session.lock);
		if (session.cache && session.cache->stream == stream) {
			session.cache.reset();
		}
		return failure;
	}
	session.query_state = QueryState::FINISHED;
	response.total_batches = stream->produced - stream->prepare_batches;
	guard.unlock();
	SyncCache(session, *stream);
	return response;
}

Message Server::HandleSendData(Session &session, Message &request) {
	std::shared_ptr<ClientDataStream> stream;
	std::shared_ptr<ResultStream> statement;
	std::optional<Message> abort_error;
	{
		std::lock_guard<std::mutex> guard(session.lock);
		auto entry = session.client_streams.find(request.stream_id);
		if (entry != session.client_streams.end()) {
			stream = entry->second;
		}
		statement = session.stream;
		abort_error = session.abort_error;
	}
	if (!stream) {
		return Message::Error("No active data stream '" + request.stream_id + "'");
	}
	// the statement can fail before its scan sees the stream error
	if (!statement && abort_error) {
		return *abort_error;
	}
	if (statement) {
		std::lock_guard<std::mutex> guard(statement->lock);
		if (statement->error) {
			return *statement->error;
		}
	}
	if (!request.received_chunks.empty()) {
		if (!request.batch_index) {
			return Message::Error("send_data_request is missing its batch index");
		}
		// an estimate of the decoded size: the budget only has to bound it
		idx_t bytes = 0;
		for (auto &chunk : request.received_chunks) {
			bytes += chunk.GetRowCount() * chunk.GetVectorCount() * 16 + 64;
		}
		stream->Push(*request.batch_index, std::move(request.received_chunks), bytes);
	}
	if (request.total_batches) {
		stream->Finish(*request.total_batches);
	}
	{
		std::lock_guard<std::mutex> guard(stream->lock);
		if (!stream->error.empty()) {
			return Message::Error(stream->error);
		}
	}
	return Message(MessageType::SEND_DATA_RESPONSE);
}

} // namespace quack
