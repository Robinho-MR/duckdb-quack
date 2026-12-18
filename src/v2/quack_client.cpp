#include "quack_client.hpp"

#include "quack_common.hpp"
#include "quack_server.hpp"

#include <chrono>
#include <random>

namespace quack {

using namespace duckdb::cxx;

std::vector<LogicalType> DecodeTypes(const Message &response) {
	std::vector<LogicalType> types;
	for (auto &serialized : response.result_types) {
		idx_t bytes_read = 0;
		types.push_back(LogicalType::Deserialize(serialized, bytes_read));
	}
	return types;
}

static std::vector<std::pair<std::string, std::string>> ExtraHeaders(const std::optional<Secret> &secret) {
	std::vector<std::pair<std::string, std::string>> result;
	if (!secret) {
		return result;
	}
	auto headers = secret->GetValue("extra_http_headers");
	if (!headers || headers->IsNull()) {
		return result;
	}
	// a MAP value lists its keys and values alternating
	for (idx_t i = 0; i + 1 < headers->GetChildCount(); i += 2) {
		result.emplace_back(headers->GetChild(i).ToText(), headers->GetChild(i + 1).ToText());
	}
	return result;
}

void ClientConnection::ValidateClientId(const std::string &client_id) {
	if (!client_id.empty() && client_id.size() < 4) {
		throw InvalidInputException("client_id must be at least 4 characters long");
	}
}

void ClientConnection::ValidateHeartbeatTimeout(uint64_t heartbeat_timeout_seconds) {
	if (heartbeat_timeout_seconds == 0) {
		throw InvalidInputException("heartbeat_timeout must be greater than zero");
	}
	if (heartbeat_timeout_seconds > MAX_HEARTBEAT_TIMEOUT_SECONDS) {
		throw InvalidInputException("heartbeat_timeout is too large");
	}
}

std::string ClientConnection::ResolveClientId(Context &context, const std::optional<Value> &value) {
	if (value) {
		if (value->IsNull()) {
			throw InvalidInputException("client_id cannot be null");
		}
		return value->ToText();
	}
	return GetStringSetting(context.GetConfig(), "quack_default_client_id", "");
}

idx_t ClientConnection::ResolveHeartbeatTimeout(Context &context, const std::optional<Value> &value) {
	uint64_t timeout;
	if (value) {
		if (value->IsNull()) {
			throw InvalidInputException("heartbeat_timeout cannot be null");
		}
		timeout = value->Cast(context.GetFactory(), context.GetFactory().ParseType("UBIGINT")).Get<uint64_t>();
	} else {
		timeout = GetUBigintSetting(context.GetConfig(), "quack_default_heartbeat_timeout", 60);
	}
	ValidateHeartbeatTimeout(timeout);
	return timeout;
}

std::shared_ptr<ClientConnection> ClientConnection::Connect(Context &context, QuackUri uri, std::string token,
                                                            std::string client_id, idx_t heartbeat_timeout_seconds) {
	ValidateClientId(client_id);
	ValidateHeartbeatTimeout(heartbeat_timeout_seconds);
	// the secret scoped to the endpoint supplies what the caller did not: the
	// token and the pinned certificate
	auto secret = FindQuackSecret(context, std::nullopt, uri.CanonicalUri(), false);
	if (secret) {
		if (token.empty()) {
			token = GetSecretToken(*secret);
		}
		auto fingerprint = GetSecretFingerprint(*secret);
		if (uri.SslFingerprint().empty() && !fingerprint.empty()) {
			uri.SetSslFingerprint(fingerprint);
			uri.SetSsl(true);
		}
	}
	if (token.empty()) {
		throw InvalidInputException("Could not find a Quack authentication token");
	}
	auto headers = ExtraHeaders(secret);
	HttpTransport transport(uri, QUACK_HTTP_TIMEOUT_SECONDS, headers);
	Message request(MessageType::CONNECTION_REQUEST);
	request.auth_string = token;
	request.client_id = client_id;
	request.heartbeat_timeout_seconds = heartbeat_timeout_seconds;
	request.min_supported_quack_version = QUACK_VERSION;
	request.max_supported_quack_version = QUACK_VERSION;
	request.client_platform = "duckdb-cxx";
	auto start = QuackNowMillis();
	auto response = DecodeMessage(transport.Post(EncodeMessage(request)), nullptr);
	if (QuackLoggingEnabled(context.GetConfig())) {
		RequestLogRecord record;
		record.message_type = request.type;
		record.client_query_id = context.GetQueryId();
		record.server = uri.Http();
		record.duration_ms = QuackNowMillis() - start;
		record.response_type = response.type;
		record.connection_id = response.connection_id;
		if (response.type == MessageType::ERROR_RESPONSE) {
			record.error = response.error_message;
		}
		WriteQuackLog(context, record);
	}
	if (response.type == MessageType::ERROR_RESPONSE) {
		ThrowRemoteError(response);
	}
	if (response.type != MessageType::CONNECTION_RESPONSE) {
		throw IOException(std::string("Unexpected response to a connection request: ") +
		                  MessageTypeName(response.type));
	}
	if (response.quack_version != QUACK_VERSION) {
		throw IOException("Incompatible Quack protocol version: server uses " + std::to_string(response.quack_version) +
		                  ", client supports " + std::to_string(QUACK_VERSION));
	}
	ValidateHeartbeatTimeout(response.heartbeat_timeout_seconds);
	auto connection = std::make_shared<ClientConnection>(
	    uri, response.connection_id, response.heartbeat_timeout_seconds, std::move(headers), context.GetInstanceRef());
	return connection;
}

ClientConnection::ClientConnection(QuackUri uri_p, std::string connection_id_p, idx_t heartbeat_timeout_seconds_p,
                                   std::vector<std::pair<std::string, std::string>> headers_p, InstanceRef instance_p)
    : uri(std::move(uri_p)), connection_id(std::move(connection_id_p)),
      heartbeat_timeout_seconds(heartbeat_timeout_seconds_p), headers(std::move(headers_p)),
      instance(std::move(instance_p)) {
	heartbeat_thread = std::thread([this] { HeartbeatLoop(); });
}

ClientConnection::~ClientConnection() {
	{
		std::lock_guard<std::mutex> guard(heartbeat_lock);
		stopping = true;
	}
	heartbeat_cv.notify_all();
	if (heartbeat_thread.joinable()) {
		heartbeat_thread.join();
	}
	try {
		auto transport = TakeTransport();
		transport->PrepareTeardownRequest();
		Message disconnect(MessageType::DISCONNECT_MESSAGE, connection_id);
		auto start = QuackNowMillis();
		auto http_start = QuackEpochMicros();
		auto body = EncodeMessage(disconnect);
		auto response_body = transport->Post(body);
		// logged like any request without a query, as the original does
		RequestLogRecord record;
		record.message_type = disconnect.type;
		record.connection_id = connection_id;
		record.server = uri.Http();
		record.http_sent = true;
		record.http_start_micros = http_start;
		record.http_duration_us = QuackEpochMicros() - http_start;
		record.http_body_length = body.size();
		auto response = DecodeMessage(response_body, nullptr);
		record.duration_ms = QuackNowMillis() - start;
		record.response_type = response.type;
		if (response.type == MessageType::ERROR_RESPONSE) {
			record.error = response.error_message;
		}
		LogWithoutContext(record);
	} catch (...) {
	}
}

void ClientConnection::HeartbeatLoop() {
	std::mt19937_64 random(std::random_device {}());
	std::uniform_real_distribution<double> jitter(0.8, 1.2);
	std::unique_lock<std::mutex> guard(heartbeat_lock);
	while (!stopping) {
		auto interval =
		    std::chrono::milliseconds(static_cast<int64_t>(heartbeat_timeout_seconds * 1000 / 3 * jitter(random)));
		if (heartbeat_cv.wait_for(guard, interval, [&] { return stopping; })) {
			break;
		}
		guard.unlock();
		try {
			Request(Message(MessageType::HEARTBEAT_REQUEST), nullptr);
		} catch (...) {
			// the next interval tries again
		}
		guard.lock();
	}
}

std::unique_ptr<HttpTransport> ClientConnection::TakeTransport() {
	{
		std::lock_guard<std::mutex> guard(pool_lock);
		if (!pool.empty()) {
			auto result = std::move(pool.back());
			pool.pop_back();
			return result;
		}
	}
	return std::make_unique<HttpTransport>(uri, QUACK_HTTP_TIMEOUT_SECONDS, headers);
}

void ClientConnection::StoreTransport(std::unique_ptr<HttpTransport> transport) {
	std::lock_guard<std::mutex> guard(pool_lock);
	// an idle connection beyond the cap only pins a connection slot of the server
	if (pool.size() < 16) {
		pool.push_back(std::move(transport));
	}
}

void ClientConnection::LogWithoutContext(const RequestLogRecord &record) {
	try {
		if (!QuackLoggingEnabled(instance)) {
			return;
		}
		// only for the factory: the row goes to the database scope, with the
		// current log configuration
		auto connection = instance.Connect();
		WriteQuackLog(instance, connection.GetFactory(), record);
	} catch (...) {
	}
}

Message ClientConnection::Request(Message request, Context *context, RequestLogRecord *deferred_log) {
	auto factory = context ? &context->GetFactory() : nullptr;
	if (server_invalidated) {
		throw InvalidInputException("The Quack server at " + uri.Uri() +
		                            " invalidated its database, so this attached "
		                            "database is gone with it. The "
		                            "server has to be restarted; DETACH and ATTACH "
		                            "again to use it afterwards.");
	}
	if (request.connection_id.empty()) {
		// a CANCEL can name another session of the server
		request.connection_id = connection_id;
		// an in-process server running a statement for this connection would
		// supersede itself
		auto session = Server::CurrentSession();
		if (session && session->id == connection_id) {
			throw InvalidInputException("A statement cannot route back through its own connection "
			                            "(database " +
			                            uri.Uri() + " is attached through the connection this statement runs for)");
		}
	}
	if (context && !request.client_query_id) {
		// the server's log rows name the query of this client they were made for
		request.client_query_id = context->GetQueryId();
	}
	bool should_log = deferred_log || !context || QuackLoggingEnabled(context->GetConfig());
	auto start = should_log ? QuackNowMillis() : 0;
	auto http_start = should_log ? QuackEpochMicros() : 0;
	auto body = EncodeMessage(request);
	auto transport = TakeTransport();
	auto response_body = transport->Post(body);
	auto http_duration_us = should_log ? QuackEpochMicros() - http_start : 0;
	StoreTransport(std::move(transport));
	auto response = DecodeMessage(response_body, factory);
	if (should_log) {
		RequestLogRecord record;
		record.message_type = request.type;
		record.connection_id = request.connection_id;
		record.client_query_id = request.client_query_id;
		record.query = request.sql_query;
		record.server = uri.Http();
		record.duration_ms = QuackNowMillis() - start;
		record.response_type = response.type;
		if (response.type == MessageType::ERROR_RESPONSE) {
			record.error = response.error_message;
		}
		record.http_sent = true;
		record.http_start_micros = http_start;
		record.http_duration_us = http_duration_us;
		record.http_body_length = body.size();
		if (deferred_log) {
			*deferred_log = std::move(record);
		} else if (context) {
			WriteQuackLog(*context, record);
		} else {
			LogWithoutContext(record);
		}
	}
	if (response.type == MessageType::ERROR_RESPONSE) {
		if (response.must_invalidate) {
			server_invalidated = true;
		}
		ThrowRemoteError(response);
	}
	return response;
}

void ClientConnection::FetchRemaining(Context &context, const QueryUuid &uuid, std::vector<DataChunk> &result) {
	for (uint64_t batch_index = 1;; batch_index++) {
		Message fetch(MessageType::FETCH_REQUEST);
		fetch.query_uuid = uuid;
		fetch.fetch_batch_index = batch_index;
		fetch.ack_index = batch_index - 1;
		auto response = Request(std::move(fetch), &context);
		if (response.received_chunks.empty()) {
			return;
		}
		for (auto &chunk : response.received_chunks) {
			result.push_back(std::move(chunk));
		}
	}
}

RemoteResult ClientConnection::Query(Context &context, const std::string &sql, QueryUuid uuid) {
	Message prepare(MessageType::PREPARE_REQUEST);
	prepare.sql_query = sql;
	prepare.query_uuid = uuid;
	auto response = Request(std::move(prepare), &context);
	RemoteResult result;
	result.types = DecodeTypes(response);
	result.names = response.result_names;
	result.chunks = std::move(response.received_chunks);
	if (response.needs_more_fetch) {
		FetchRemaining(context, response.query_uuid, result.chunks);
	}
	return result;
}

void ClientConnection::Cancel(const QueryUuid &uuid) {
	try {
		Message cancel(MessageType::CANCEL_REQUEST);
		cancel.query_uuid = uuid;
		Request(std::move(cancel), nullptr);
	} catch (...) {
	}
}

} // namespace quack
