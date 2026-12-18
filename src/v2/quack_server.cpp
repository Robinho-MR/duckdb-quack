#include "quack_server.hpp"

#include "quack_error_codes.hpp"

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
				error = "The client data stream holds a batch beyond its announced count of " + std::to_string(total);
			} else if (received.size() < total) {
				error = "Quack stream ended with " + std::to_string(received.size()) + " of " + std::to_string(total) +
				        " batches received";
			}
		}
	}
	cv.notify_all();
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

//! Runs the statements of a PREPARE and cuts the rows of the last one into batches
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
		for (idx_t i = 0; i + 1 < statements.size(); i++) {
			session.connection.Execute(statements[i]).Drain();
		}
		auto result = session.connection.Execute(statements.back());
		std::optional<DataChunk> first;
		std::optional<Schema> schema;
		try {
			schema = result.GetSchema();
		} catch (Exception &ex) {
			if (ex.GetCode() != DUCKDB_V2_ERROR_INPUT_METADATA_DEFERRED) {
				throw;
			}
			first = result.FetchChunk();
			schema = result.GetSchema();
		}
		{
			std::lock_guard<std::mutex> guard(stream->lock);
			for (idx_t i = 0; i < schema->GetFieldCount(); i++) {
				stream->types.push_back(schema->GetFieldType(i).Serialize(WIRE_STORAGE_VERSION));
				stream->names.emplace_back(schema->GetFieldName(i));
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
			DataChunk chunk = first ? std::move(*first) : result.FetchChunk();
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
		std::lock_guard<std::mutex> guard(session.lock);
		streams = std::move(session.client_streams);
		session.client_streams.clear();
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
Server::Server(Context &context, QuackUri uri_p, std::string token_p, std::string cert_file, std::string key_file,
               std::shared_ptr<QuackState> state_p)
    : instance(context.GetInstanceRef()), control(instance.Connect()), uri(std::move(uri_p)), token(std::move(token_p)),
      state(std::move(state_p)) {
	auto &config = context.GetConfig();
	auto max_connections = GetUBigintSetting(config, "quack_server_max_connections", 1024);
	auto keep_alive = GetUBigintSetting(config, "quack_server_keep_alive_timeout", 300);
	http = std::make_unique<HttpServer>(
	    uri, cert_file, key_file, max_connections, keep_alive,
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
		result.push_back(ConnectionSnapshot {session->id, session->client_id_hash, session->sql_query,
		                                     session->query_state.load(), session->query_started_at_us});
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

std::string Server::Handle(const std::string &body, const std::string &) {
	Message response;
	try {
		response = Dispatch(body);
	} catch (std::exception &ex) {
		response = ErrorFromException(ex);
	} catch (...) {
		response = Message::Error("Unknown error while handling request");
	}
	return EncodeMessage(response);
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

Message Server::Dispatch(const std::string &body) {
	auto request = DecodeMessage(body, &control.GetFactory());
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
		// the last reference closes the session: off this thread, its statement may take a while to stop
		std::thread([removed]() mutable { removed.reset(); }).detach();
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
		return Message(MessageType::SUCCESS_RESPONSE);
	}
	case MessageType::ACKNOWLEDGEMENT:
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
			std::thread([expired]() mutable { expired.clear(); }).detach();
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
	auto stream = std::make_shared<ResultStream>();
	stream->budget_bytes =
	    GetUBigintSetting(config, "quack_server_stream_buffer_bytes", QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT);
	auto target_batch_bytes = GetUBigintSetting(config, "quack_target_batch_bytes", QUACK_TARGET_BATCH_BYTES_DEFAULT);
	{
		std::lock_guard<std::mutex> guard(session.lock);
		session.stream = stream;
		session.query_uuid = request.query_uuid;
		session.abort_error.reset();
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
			stream->buffered_bytes -= entry->second.bytes;
			for (auto &chunk : entry->second.chunks) {
				response.chunks.push_back(std::move(chunk));
			}
			stream->batches.erase(entry);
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
	for (auto it = stream->batches.begin(); it != stream->batches.end() && it->first <= dense_ack;) {
		stream->buffered_bytes -= it->second.bytes;
		it = stream->batches.erase(it);
	}
	stream->cv.notify_all();
	stream->cv.wait(
	    guard, [&] { return stream->batches.count(dense_index) || stream->finished || stream->error.has_value(); });
	auto entry = stream->batches.find(dense_index);
	Message response(MessageType::FETCH_RESPONSE);
	if (entry != stream->batches.end()) {
		// kept until acknowledged, so that a retry gets the same batch
		response.chunks = entry->second.chunks;
		response.batch_index = request.fetch_batch_index;
		return response;
	}
	if (stream->error) {
		return *stream->error;
	}
	session.query_state = QueryState::FINISHED;
	response.total_batches = stream->produced - stream->prepare_batches;
	return response;
}

Message Server::HandleSendData(Session &session, Message &request) {
	std::shared_ptr<ClientDataStream> stream;
	std::shared_ptr<ResultStream> statement;
	{
		std::lock_guard<std::mutex> guard(session.lock);
		auto entry = session.client_streams.find(request.stream_id);
		if (entry != session.client_streams.end()) {
			stream = entry->second;
		}
		statement = session.stream;
	}
	if (!stream) {
		return Message::Error("No active data stream '" + request.stream_id + "'");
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
