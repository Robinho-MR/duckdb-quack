#include "quack_log.hpp"

#include "quack_common.hpp"

#include <chrono>

namespace quack {

using namespace duckdb::cxx;

static const char *QUACK_LOG_MESSAGE_TYPE = "STRUCT(message_type VARCHAR, quack_connection_id VARCHAR, client_id_hash "
                                            "VARCHAR, client_query_id UBIGINT, "
                                            "query VARCHAR, server VARCHAR, duration_ms BIGINT, response_type VARCHAR, "
                                            "error VARCHAR, client_address VARCHAR)";

void RegisterQuackLogType(Extension &extension, Factory &factory) {
	auto log_type = LogType::Create(factory);
	log_type.SetName(QUACK_LOG_TYPE)
	    .SetLevel(QUACK_LOG_LEVEL)
	    .SetMessageType(factory.ParseType(QUACK_LOG_MESSAGE_TYPE));
	extension.Register(log_type);
}

bool QuackLoggingEnabled(const Config &config) {
	return GetBoolSetting(config, "enable_logging", true);
}

bool QuackLoggingEnabled(const InstanceRef &instance) {
	try {
		auto setting = instance.GetSetting("enable_logging");
		return !setting || setting->IsNull() || setting->Get<bool>();
	} catch (...) {
		return false;
	}
}

int64_t QuackNowMillis() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

//! Valid UTF-8 of the text: an invalid byte becomes U+FFFD
static std::string MakeValidUtf8(const std::string &text) {
	std::string result;
	result.reserve(text.size());
	idx_t i = 0;
	while (i < text.size()) {
		auto byte = static_cast<unsigned char>(text[i]);
		idx_t length = byte < 0x80 ? 1 : (byte >> 5) == 0x6 ? 2 : (byte >> 4) == 0xE ? 3 : (byte >> 3) == 0x1E ? 4 : 0;
		bool valid = length > 0 && i + length <= text.size();
		for (idx_t k = 1; valid && k < length; k++) {
			valid = (static_cast<unsigned char>(text[i + k]) >> 6) == 0x2;
		}
		if (!valid) {
			result += "\xEF\xBF\xBD";
			i++;
			continue;
		}
		result.append(text, i, length);
		i += length;
	}
	return result;
}

static Value LogText(Factory &factory, const LogicalType &varchar, const std::string &text, idx_t max_bytes = 0) {
	if (text.empty()) {
		return Value::CreateNull(factory, varchar);
	}
	bool truncated = max_bytes > 0 && text.size() > max_bytes;
	auto result = MakeValidUtf8(truncated ? text.substr(0, max_bytes) : text);
	// the logger takes the message as a C string, so a NUL would end it early
	std::string escaped;
	for (auto c : result) {
		if (c == '\0') {
			escaped += "\\0";
		} else {
			escaped += c;
		}
	}
	if (truncated) {
		escaped += "...(" + std::to_string(text.size()) + " bytes)";
	}
	return Value::Create(factory, varchar_t(escaped));
}

static std::string LogMessageType(MessageType type) {
	auto name = MessageTypeName(type);
	if (name) {
		return name;
	}
	return "UNKNOWN(" + std::to_string(static_cast<int>(type)) + ")";
}

std::string QuackLogMessage(Factory &factory, const RequestLogRecord &record) {
	auto varchar = factory.ParseType("VARCHAR");
	std::vector<std::pair<std::string, Value>> fields;
	fields.emplace_back("message_type", Value::Create(factory, varchar_t(LogMessageType(record.message_type))));
	fields.emplace_back("quack_connection_id",
	                    LogText(factory, varchar, record.connection_id, QUACK_LOG_MAX_CONNECTION_ID_BYTES));
	fields.emplace_back("client_id_hash", LogText(factory, varchar, record.client_id_hash));
	fields.emplace_back("client_query_id", record.client_query_id
	                                           ? Value::Create(factory, uint64_t(*record.client_query_id))
	                                           : Value::CreateNull(factory, factory.ParseType("UBIGINT")));
	fields.emplace_back("query", LogText(factory, varchar, record.query));
	fields.emplace_back("server", LogText(factory, varchar, record.server));
	fields.emplace_back("duration_ms", Value::Create(factory, int64_t(record.duration_ms)));
	fields.emplace_back("response_type", Value::Create(factory, varchar_t(LogMessageType(record.response_type))));
	fields.emplace_back("error", LogText(factory, varchar, record.error));
	fields.emplace_back("client_address", LogText(factory, varchar, record.client_address));
	return Value::CreateStruct(factory, fields).ToText();
}

//! The row of DuckDB's HTTP log type for the POST a client request went out
//! with: the transport is the extension's own, so DuckDB's HTTP layer does not
//! log it
static std::string HttpLogMessage(Factory &factory, const RequestLogRecord &record) {
	auto varchar = factory.ParseType("VARCHAR");
	std::vector<std::pair<std::string, Value>> request;
	request.emplace_back("type", Value::Create(factory, varchar_t("POST")));
	request.emplace_back("url", Value::Create(factory, varchar_t(record.server + "/quack")));
	request.emplace_back("start_time", Value::Create(factory, timestamp_tz_t {record.http_start_micros}));
	request.emplace_back("duration_ms", Value::Create(factory, int64_t(record.http_duration_us / 1000)));
	request.emplace_back("duration_us", Value::Create(factory, int64_t(record.http_duration_us)));
	request.emplace_back("request_body_length", Value::Create(factory, uint64_t(record.http_body_length)));
	if (record.http_headers.empty()) {
		request.emplace_back("headers", Value::CreateMap(factory, varchar, varchar));
	} else {
		std::vector<std::pair<Value, Value>> headers;
		for (auto &header : record.http_headers) {
			headers.emplace_back(Value::Create(factory, varchar_t(header.first)),
			                     Value::Create(factory, varchar_t(header.second)));
		}
		request.emplace_back("headers", Value::CreateMap(factory, headers));
	}
	// a POST that did not get a 200 throws before it is logged
	std::vector<std::pair<std::string, Value>> response;
	response.emplace_back("status", Value::Create(factory, varchar_t("OK_200")));
	response.emplace_back("reason", Value::Create(factory, varchar_t("OK")));
	response.emplace_back("headers", Value::CreateMap(factory, varchar, varchar));
	std::vector<std::pair<std::string, Value>> fields;
	fields.emplace_back("request", Value::CreateStruct(factory, request));
	fields.emplace_back("response", Value::CreateStruct(factory, response));
	return Value::CreateStruct(factory, fields).ToText();
}

template <class T>
static void WriteLogRows(const T &target, Factory &factory, const RequestLogRecord &record) {
	try {
		target.Log(QUACK_LOG_LEVEL, QuackLogMessage(factory, record), QUACK_LOG_TYPE);
	} catch (...) {
	}
	if (!record.http_sent) {
		return;
	}
	try {
		target.Log(LogLevel::LOG_DEBUG, HttpLogMessage(factory, record), "HTTP");
	} catch (...) {
	}
}

void WriteQuackLog(Context &context, const RequestLogRecord &record) {
	WriteLogRows(context, context.GetFactory(), record);
}

void WriteQuackLog(const InstanceRef &instance, Factory &factory, const RequestLogRecord &record) {
	WriteLogRows(instance, factory, record);
}

int64_t QuackEpochMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

} // namespace quack
