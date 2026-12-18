//===----------------------------------------------------------------------===//
// The Quack wire protocol: the messages, in DuckDB's binary serialization format
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb_cpp.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace quack {

using duckdb::cxx::idx_t;

//! Quack wire-protocol version. Client and server agree on it during the connection handshake.
constexpr idx_t QUACK_VERSION = 3;
//! Upper bound both peers enforce on the heartbeat lease timeout
constexpr idx_t MAX_HEARTBEAT_TIMEOUT_SECONDS = static_cast<idx_t>(INT64_MAX / 1000);
//! The storage version the chunks and types on the wire are written for
constexpr const char *WIRE_STORAGE_VERSION = "v2.0.0";

enum class MessageType : uint8_t {
	INVALID = 0,
	CONNECTION_REQUEST = 1,
	CONNECTION_RESPONSE = 2,
	PREPARE_REQUEST = 3,
	PREPARE_RESPONSE = 4,
	FETCH_REQUEST = 7,
	FETCH_RESPONSE = 8,
	SEND_DATA_REQUEST = 9,
	SUCCESS_RESPONSE = 10,
	DISCONNECT_MESSAGE = 11,
	CANCEL_REQUEST = 12,
	SEND_DATA_RESPONSE = 14,
	ACKNOWLEDGEMENT = 15,
	HEARTBEAT_REQUEST = 16,
	ERROR_RESPONSE = 100
};

const char *MessageTypeName(MessageType type);

//! A 128-bit query id, as DuckDB's hugeint_t
struct QueryUuid {
	int64_t upper = 0;
	uint64_t lower = 0;

	bool IsZero() const {
		return upper == 0 && lower == 0;
	}
	bool operator==(const QueryUuid &other) const {
		return upper == other.upper && lower == other.lower;
	}
	bool operator!=(const QueryUuid &other) const {
		return !(*this == other);
	}
	std::string ToString() const;
	static QueryUuid Random();
};

//! Writes DuckDB's binary serialization format: field ids, LEB128 varints and 0xFFFF object terminators
class WireWriter {
public:
	void Field(uint16_t field_id);
	void EndObject();
	void Unsigned(uint64_t value);
	void Signed(int64_t value);
	void Bool(bool value);
	void String(std::string_view value);
	void Uuid(const QueryUuid &value);
	void OptionalIndex(std::optional<uint64_t> value);
	void Raw(std::string_view bytes);

	std::string &Data() {
		return data;
	}

private:
	std::string data;
};

//! Reads what `WireWriter` writes. Throws on malformed input.
class WireReader {
public:
	explicit WireReader(std::string_view data) : data(data) {
	}

	//! Whether the next field is `field_id` (consumes it when it is)
	bool TryField(uint16_t field_id);
	void ExpectField(uint16_t field_id);
	void ExpectEndObject();
	uint64_t Unsigned();
	int64_t Signed();
	bool Bool();
	std::string String();
	QueryUuid Uuid();
	std::optional<uint64_t> OptionalIndex();
	//! The bytes that remain, without consuming them
	std::string_view Remaining() const {
		return data.substr(position);
	}
	void Skip(idx_t count);
	bool AtEnd() const {
		return position >= data.size();
	}

private:
	uint16_t PeekFieldId() const;
	uint8_t Byte();

	std::string_view data;
	idx_t position = 0;
};

//! Chunks of a received message. A copy of a message does not get them: they are not copyable.
struct ReceivedChunks : std::vector<duckdb::cxx::DataChunk> {
	ReceivedChunks() = default;
	ReceivedChunks(const ReceivedChunks &) : std::vector<duckdb::cxx::DataChunk>() {
	}
	ReceivedChunks &operator=(const ReceivedChunks &) {
		clear();
		return *this;
	}
	ReceivedChunks(ReceivedChunks &&) = default;
	ReceivedChunks &operator=(ReceivedChunks &&) = default;
};

//! One message. The fields of every message type live side by side: a message uses the ones of its type.
struct Message {
	Message() = default;
	explicit Message(MessageType type, std::string connection_id = std::string())
	    : type(type), connection_id(std::move(connection_id)) {
	}

	// the header
	MessageType type = MessageType::INVALID;
	std::string connection_id;
	std::optional<uint64_t> client_query_id;

	// CONNECTION_REQUEST
	std::string auth_string;
	std::string client_duckdb_version;
	std::string client_platform;
	uint64_t min_supported_quack_version = 0;
	uint64_t max_supported_quack_version = 0;
	std::string client_id;
	//! CONNECTION_REQUEST and CONNECTION_RESPONSE
	uint64_t heartbeat_timeout_seconds = 0;

	// CONNECTION_RESPONSE
	std::string server_duckdb_version;
	std::string server_platform;
	uint64_t quack_version = 0;

	// PREPARE_REQUEST
	std::string sql_query;
	//! PREPARE_REQUEST, PREPARE_RESPONSE, FETCH_REQUEST, CANCEL_REQUEST and ACKNOWLEDGEMENT
	QueryUuid query_uuid;
	std::optional<uint64_t> inline_rows;

	// PREPARE_RESPONSE
	//! The result types, each a serialized LogicalType
	std::vector<std::string> result_types;
	std::vector<std::string> result_names;
	bool needs_more_fetch = false;
	//! Serialized chunks to send: the inline rows of PREPARE_RESPONSE, the rows of FETCH_RESPONSE and
	//! SEND_DATA_REQUEST
	std::vector<std::string> chunks;
	//! The chunks of a received message, deserialized
	ReceivedChunks received_chunks;

	// FETCH_REQUEST
	uint64_t fetch_batch_index = 0;
	uint64_t ack_index = 0;

	// FETCH_RESPONSE and SEND_DATA_REQUEST
	std::optional<uint64_t> total_batches;
	std::optional<uint64_t> batch_index;

	// SEND_DATA_REQUEST
	std::string stream_id;

	// SEND_DATA_RESPONSE
	std::optional<uint64_t> accept_budget;

	// ERROR_RESPONSE
	std::string error_message;
	std::string exception_type;
	std::map<std::string, std::string> extra_info;
	bool must_invalidate = false;

	//! An ERROR_RESPONSE for an error message of a type, e.g. "Invalid Input"
	static Message Error(std::string message, std::string exception_type = "Invalid Input");
};

std::string EncodeMessage(const Message &message);
//! Decodes a message. The factory makes the chunks a message carries: a message with chunks fails without one.
Message DecodeMessage(std::string_view data, duckdb::cxx::Factory *factory);

//! The ErrorCode of DuckDB's C++ API for an exception type name of DuckDB, e.g. "Binder"
int ErrorCodeForExceptionType(std::string_view exception_type);
//! The exception type name for an ErrorCode of DuckDB's C++ API
std::string ExceptionTypeForErrorCode(int code);
//! Throws the error an ERROR_RESPONSE carries, as an exception of its type. A type that would invalidate the database
//! that receives it (fatal, internal) becomes an invalid-input error.
[[noreturn]] void ThrowRemoteError(const Message &error);
//! An ERROR_RESPONSE for an exception caught while handling a request
Message ErrorFromException(const std::exception &ex);

} // namespace quack
