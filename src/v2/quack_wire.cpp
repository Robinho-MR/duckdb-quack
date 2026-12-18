#include "quack_wire.hpp"
#include "quack_error_codes.hpp"

#include <cstring>
#include <random>

namespace quack {

using namespace duckdb::cxx;

static constexpr uint16_t OBJECT_END = 0xFFFF;
static constexpr uint64_t INVALID_INDEX = static_cast<uint64_t>(-1);

const char *MessageTypeName(MessageType type) {
	switch (type) {
	case MessageType::INVALID:
		return "INVALID";
	case MessageType::CONNECTION_REQUEST:
		return "CONNECTION_REQUEST";
	case MessageType::CONNECTION_RESPONSE:
		return "CONNECTION_RESPONSE";
	case MessageType::PREPARE_REQUEST:
		return "PREPARE_REQUEST";
	case MessageType::PREPARE_RESPONSE:
		return "PREPARE_RESPONSE";
	case MessageType::FETCH_REQUEST:
		return "FETCH_REQUEST";
	case MessageType::FETCH_RESPONSE:
		return "FETCH_RESPONSE";
	case MessageType::SEND_DATA_REQUEST:
		return "SEND_DATA_REQUEST";
	case MessageType::SUCCESS_RESPONSE:
		return "SUCCESS_RESPONSE";
	case MessageType::DISCONNECT_MESSAGE:
		return "DISCONNECT_MESSAGE";
	case MessageType::CANCEL_REQUEST:
		return "CANCEL_REQUEST";
	case MessageType::SEND_DATA_RESPONSE:
		return "SEND_DATA_RESPONSE";
	case MessageType::ACKNOWLEDGEMENT:
		return "ACKNOWLEDGEMENT";
	case MessageType::HEARTBEAT_REQUEST:
		return "HEARTBEAT_REQUEST";
	case MessageType::ERROR_RESPONSE:
		return "ERROR_RESPONSE";
	default:
		return "UNKNOWN";
	}
}

std::string QueryUuid::ToString() const {
	char buffer[40];
	snprintf(buffer, sizeof(buffer), "%016llx%016llx", static_cast<unsigned long long>(upper),
	         static_cast<unsigned long long>(lower));
	return buffer;
}

QueryUuid QueryUuid::Random() {
	std::random_device device;
	std::mt19937_64 engine((static_cast<uint64_t>(device()) << 32) ^ device());
	QueryUuid result;
	do {
		result.upper = static_cast<int64_t>(engine());
		result.lower = engine();
	} while (result.IsZero());
	return result;
}

//===--------------------------------------------------------------------===//
// WireWriter
//===--------------------------------------------------------------------===//
void WireWriter::Field(uint16_t field_id) {
	data.append(reinterpret_cast<const char *>(&field_id), sizeof(field_id));
}

void WireWriter::EndObject() {
	Field(OBJECT_END);
}

void WireWriter::Unsigned(uint64_t value) {
	do {
		uint8_t byte = value & 0x7F;
		value >>= 7;
		if (value != 0) {
			byte |= 0x80;
		}
		data.push_back(static_cast<char>(byte));
	} while (value != 0);
}

void WireWriter::Signed(int64_t value) {
	bool more = true;
	while (more) {
		uint8_t byte = value & 0x7F;
		value >>= 7;
		if ((value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0)) {
			more = false;
		} else {
			byte |= 0x80;
		}
		data.push_back(static_cast<char>(byte));
	}
}

void WireWriter::Bool(bool value) {
	data.push_back(value ? 1 : 0);
}

void WireWriter::String(std::string_view value) {
	Unsigned(value.size());
	data.append(value.data(), value.size());
}

void WireWriter::Uuid(const QueryUuid &value) {
	Signed(value.upper);
	Unsigned(value.lower);
}

void WireWriter::OptionalIndex(std::optional<uint64_t> value) {
	Unsigned(value ? *value : INVALID_INDEX);
}

void WireWriter::Raw(std::string_view bytes) {
	data.append(bytes.data(), bytes.size());
}

//===--------------------------------------------------------------------===//
// WireReader
//===--------------------------------------------------------------------===//
[[noreturn]] static void Malformed(const char *what) {
	throw Exception(DUCKDB_V2_ERROR_DATABASE_SERIALIZATION, std::string("Malformed Quack message: ") + what);
}

uint16_t WireReader::PeekFieldId() const {
	if (position + sizeof(uint16_t) > data.size()) {
		Malformed("truncated field id");
	}
	uint16_t field_id;
	memcpy(&field_id, data.data() + position, sizeof(field_id));
	return field_id;
}

bool WireReader::TryField(uint16_t field_id) {
	if (PeekFieldId() != field_id) {
		return false;
	}
	position += sizeof(uint16_t);
	return true;
}

void WireReader::ExpectField(uint16_t field_id) {
	if (!TryField(field_id)) {
		Malformed("unexpected field");
	}
}

void WireReader::ExpectEndObject() {
	// a newer peer may send fields this version does not know: skip nothing, but fail loudly
	if (!TryField(OBJECT_END)) {
		Malformed("expected the end of an object");
	}
}

uint8_t WireReader::Byte() {
	if (position >= data.size()) {
		Malformed("truncated value");
	}
	return static_cast<uint8_t>(data[position++]);
}

uint64_t WireReader::Unsigned() {
	uint64_t result = 0;
	idx_t shift = 0;
	while (true) {
		auto byte = Byte();
		if (shift < 64) {
			result |= static_cast<uint64_t>(byte & 0x7F) << shift;
		}
		shift += 7;
		if ((byte & 0x80) == 0) {
			break;
		}
		if (shift > 70) {
			Malformed("varint too long");
		}
	}
	return result;
}

int64_t WireReader::Signed() {
	int64_t result = 0;
	idx_t shift = 0;
	uint8_t byte;
	do {
		byte = Byte();
		if (shift < 64) {
			result |= static_cast<int64_t>(static_cast<uint64_t>(byte & 0x7F) << shift);
		}
		shift += 7;
		if (shift > 70) {
			Malformed("varint too long");
		}
	} while (byte & 0x80);
	if (shift < 64 && (byte & 0x40)) {
		result |= static_cast<int64_t>(~uint64_t(0) << shift);
	}
	return result;
}

bool WireReader::Bool() {
	return Byte() != 0;
}

std::string WireReader::String() {
	auto length = Unsigned();
	if (length > data.size() - position) {
		Malformed("truncated string");
	}
	std::string result(data.data() + position, length);
	position += length;
	return result;
}

QueryUuid WireReader::Uuid() {
	QueryUuid result;
	result.upper = Signed();
	result.lower = Unsigned();
	return result;
}

std::optional<uint64_t> WireReader::OptionalIndex() {
	auto value = Unsigned();
	if (value == INVALID_INDEX) {
		return std::nullopt;
	}
	return value;
}

void WireReader::Skip(idx_t count) {
	if (count > data.size() - position) {
		Malformed("truncated object");
	}
	position += count;
}

//===--------------------------------------------------------------------===//
// Messages
//===--------------------------------------------------------------------===//
Message Message::Error(std::string message, std::string exception_type) {
	Message result(MessageType::ERROR_RESPONSE);
	result.error_message = std::move(message);
	result.exception_type = std::move(exception_type);
	return result;
}

// WritePropertyWithDefault: a property equal to its default is left out
static void WriteString(WireWriter &writer, uint16_t field, const std::string &value) {
	if (!value.empty()) {
		writer.Field(field);
		writer.String(value);
	}
}

static void WriteIndex(WireWriter &writer, uint16_t field, uint64_t value) {
	if (value != 0) {
		writer.Field(field);
		writer.Unsigned(value);
	}
}

static void WriteOptionalIndex(WireWriter &writer, uint16_t field, std::optional<uint64_t> value) {
	if (value) {
		writer.Field(field);
		writer.OptionalIndex(value);
	}
}

static void WriteChunkBlob(WireWriter &writer, const std::vector<std::string> &chunks) {
	for (auto &chunk : chunks) {
		writer.Raw(chunk);
	}
}

static std::string ReadString(WireReader &reader, uint16_t field) {
	return reader.TryField(field) ? reader.String() : std::string();
}

static uint64_t ReadIndex(WireReader &reader, uint16_t field) {
	return reader.TryField(field) ? reader.Unsigned() : 0;
}

static std::optional<uint64_t> ReadOptionalIndex(WireReader &reader, uint16_t field) {
	return reader.TryField(field) ? reader.OptionalIndex() : std::nullopt;
}

//! Reads `count` chunks that follow each other, each a serialized DataChunk object
static void ReadChunks(WireReader &reader, uint64_t count, Factory *factory, std::vector<DataChunk> &chunks) {
	if (count > 0 && !factory) {
		throw InternalException("Quack message with rows decoded without a factory");
	}
	for (uint64_t i = 0; i < count; i++) {
		idx_t bytes_read = 0;
		chunks.push_back(DataChunk::Deserialize(*factory, reader.Remaining(), bytes_read));
		reader.Skip(bytes_read);
	}
}

//! The length of the serialized object at the start of the reader, read as a LogicalType
static std::string ReadTypeObject(WireReader &reader) {
	auto remaining = reader.Remaining();
	idx_t bytes_read = 0;
	LogicalType::Deserialize(remaining, bytes_read);
	reader.Skip(bytes_read);
	return std::string(remaining.substr(0, bytes_read));
}

std::string EncodeMessage(const Message &message) {
	WireWriter writer;
	// the header
	writer.Field(1);
	writer.Unsigned(static_cast<uint8_t>(message.type));
	WriteString(writer, 2, message.connection_id);
	writer.Field(3);
	writer.OptionalIndex(message.client_query_id);
	writer.EndObject();
	// the body
	switch (message.type) {
	case MessageType::CONNECTION_REQUEST:
		WriteString(writer, 1, message.auth_string);
		WriteString(writer, 2, message.client_duckdb_version);
		WriteString(writer, 3, message.client_platform);
		WriteIndex(writer, 4, message.min_supported_quack_version);
		WriteIndex(writer, 5, message.max_supported_quack_version);
		WriteString(writer, 6, message.client_id);
		WriteIndex(writer, 7, message.heartbeat_timeout_seconds);
		break;
	case MessageType::CONNECTION_RESPONSE:
		WriteString(writer, 1, message.server_duckdb_version);
		WriteString(writer, 2, message.server_platform);
		WriteIndex(writer, 3, message.quack_version);
		WriteIndex(writer, 4, message.heartbeat_timeout_seconds);
		break;
	case MessageType::PREPARE_REQUEST:
		WriteString(writer, 1, message.sql_query);
		writer.Field(2);
		writer.Uuid(message.query_uuid);
		WriteOptionalIndex(writer, 3, message.inline_rows);
		break;
	case MessageType::PREPARE_RESPONSE:
		if (!message.result_types.empty()) {
			writer.Field(1);
			writer.Unsigned(message.result_types.size());
			for (auto &type : message.result_types) {
				writer.Raw(type);
			}
		}
		if (!message.result_names.empty()) {
			writer.Field(2);
			writer.Unsigned(message.result_names.size());
			for (auto &name : message.result_names) {
				writer.String(name);
			}
		}
		if (message.needs_more_fetch) {
			writer.Field(3);
			writer.Bool(true);
		}
		if (!message.chunks.empty()) {
			// vector<unique_ptr<DataChunkWrapper>>: each a present pointer to an object holding the chunk as field 300
			writer.Field(4);
			writer.Unsigned(message.chunks.size());
			for (auto &chunk : message.chunks) {
				writer.Bool(true);
				writer.Field(300);
				writer.Raw(chunk);
				writer.EndObject();
			}
		}
		writer.Field(5);
		writer.Uuid(message.query_uuid);
		break;
	case MessageType::FETCH_REQUEST:
		writer.Field(1);
		writer.Uuid(message.query_uuid);
		WriteIndex(writer, 2, message.fetch_batch_index);
		WriteIndex(writer, 3, message.ack_index);
		break;
	case MessageType::FETCH_RESPONSE:
		WriteIndex(writer, 1, message.chunks.size());
		WriteOptionalIndex(writer, 2, message.total_batches);
		WriteOptionalIndex(writer, 3, message.batch_index);
		writer.EndObject();
		WriteChunkBlob(writer, message.chunks);
		return std::move(writer.Data());
	case MessageType::SEND_DATA_REQUEST:
		WriteString(writer, 1, message.stream_id);
		WriteIndex(writer, 2, message.chunks.size());
		WriteOptionalIndex(writer, 3, message.total_batches);
		WriteOptionalIndex(writer, 4, message.batch_index);
		writer.EndObject();
		WriteChunkBlob(writer, message.chunks);
		return std::move(writer.Data());
	case MessageType::SEND_DATA_RESPONSE:
		writer.Field(1);
		writer.OptionalIndex(message.accept_budget);
		break;
	case MessageType::CANCEL_REQUEST:
		writer.Field(1);
		writer.Uuid(message.query_uuid);
		break;
	case MessageType::ACKNOWLEDGEMENT:
		if (!message.query_uuid.IsZero()) {
			writer.Field(1);
			writer.Uuid(message.query_uuid);
		}
		break;
	case MessageType::ERROR_RESPONSE:
		WriteString(writer, 1, message.error_message);
		WriteString(writer, 2, message.exception_type);
		if (!message.extra_info.empty()) {
			writer.Field(3);
			writer.Unsigned(message.extra_info.size());
			for (auto &entry : message.extra_info) {
				writer.Field(0);
				writer.String(entry.first);
				writer.Field(1);
				writer.String(entry.second);
				writer.EndObject();
			}
		}
		if (message.must_invalidate) {
			writer.Field(4);
			writer.Bool(true);
		}
		break;
	case MessageType::SUCCESS_RESPONSE:
	case MessageType::DISCONNECT_MESSAGE:
	case MessageType::HEARTBEAT_REQUEST:
		break;
	default:
		throw InternalException("Unsupported Quack message type for serialization");
	}
	writer.EndObject();
	return std::move(writer.Data());
}

Message DecodeMessage(std::string_view data, Factory *factory) {
	WireReader reader(data);
	Message message;
	// the header
	reader.ExpectField(1);
	auto type = reader.Unsigned();
	if (type > 255) {
		Malformed("message type out of range");
	}
	message.type = static_cast<MessageType>(type);
	message.connection_id = ReadString(reader, 2);
	message.client_query_id = ReadOptionalIndex(reader, 3);
	reader.ExpectEndObject();
	// the body
	switch (message.type) {
	case MessageType::CONNECTION_REQUEST:
		message.auth_string = ReadString(reader, 1);
		message.client_duckdb_version = ReadString(reader, 2);
		message.client_platform = ReadString(reader, 3);
		message.min_supported_quack_version = ReadIndex(reader, 4);
		message.max_supported_quack_version = ReadIndex(reader, 5);
		message.client_id = ReadString(reader, 6);
		message.heartbeat_timeout_seconds = ReadIndex(reader, 7);
		break;
	case MessageType::CONNECTION_RESPONSE:
		message.server_duckdb_version = ReadString(reader, 1);
		message.server_platform = ReadString(reader, 2);
		message.quack_version = ReadIndex(reader, 3);
		message.heartbeat_timeout_seconds = ReadIndex(reader, 4);
		break;
	case MessageType::PREPARE_REQUEST:
		message.sql_query = ReadString(reader, 1);
		reader.ExpectField(2);
		message.query_uuid = reader.Uuid();
		message.inline_rows = ReadOptionalIndex(reader, 3);
		break;
	case MessageType::PREPARE_RESPONSE: {
		if (reader.TryField(1)) {
			auto count = reader.Unsigned();
			for (uint64_t i = 0; i < count; i++) {
				message.result_types.push_back(ReadTypeObject(reader));
			}
		}
		if (reader.TryField(2)) {
			auto count = reader.Unsigned();
			for (uint64_t i = 0; i < count; i++) {
				message.result_names.push_back(reader.String());
			}
		}
		if (reader.TryField(3)) {
			message.needs_more_fetch = reader.Bool();
		}
		if (reader.TryField(4)) {
			auto count = reader.Unsigned();
			for (uint64_t i = 0; i < count; i++) {
				if (!reader.Bool()) {
					continue;
				}
				reader.ExpectField(300);
				ReadChunks(reader, 1, factory, message.received_chunks);
				reader.ExpectEndObject();
			}
		}
		reader.ExpectField(5);
		message.query_uuid = reader.Uuid();
		break;
	}
	case MessageType::FETCH_REQUEST:
		reader.ExpectField(1);
		message.query_uuid = reader.Uuid();
		message.fetch_batch_index = ReadIndex(reader, 2);
		message.ack_index = ReadIndex(reader, 3);
		break;
	case MessageType::FETCH_RESPONSE: {
		auto chunk_count = ReadIndex(reader, 1);
		message.total_batches = ReadOptionalIndex(reader, 2);
		message.batch_index = ReadOptionalIndex(reader, 3);
		reader.ExpectEndObject();
		ReadChunks(reader, chunk_count, factory, message.received_chunks);
		return message;
	}
	case MessageType::SEND_DATA_REQUEST: {
		message.stream_id = ReadString(reader, 1);
		auto chunk_count = ReadIndex(reader, 2);
		message.total_batches = ReadOptionalIndex(reader, 3);
		message.batch_index = ReadOptionalIndex(reader, 4);
		reader.ExpectEndObject();
		ReadChunks(reader, chunk_count, factory, message.received_chunks);
		return message;
	}
	case MessageType::SEND_DATA_RESPONSE:
		reader.ExpectField(1);
		message.accept_budget = reader.OptionalIndex();
		break;
	case MessageType::CANCEL_REQUEST:
		reader.ExpectField(1);
		message.query_uuid = reader.Uuid();
		break;
	case MessageType::ACKNOWLEDGEMENT:
		if (reader.TryField(1)) {
			message.query_uuid = reader.Uuid();
		}
		break;
	case MessageType::ERROR_RESPONSE:
		message.error_message = ReadString(reader, 1);
		message.exception_type = ReadString(reader, 2);
		if (reader.TryField(3)) {
			auto count = reader.Unsigned();
			for (uint64_t i = 0; i < count; i++) {
				reader.ExpectField(0);
				auto key = reader.String();
				reader.ExpectField(1);
				auto value = reader.String();
				reader.ExpectEndObject();
				message.extra_info[key] = value;
			}
		}
		if (reader.TryField(4)) {
			message.must_invalidate = reader.Bool();
		}
		break;
	case MessageType::SUCCESS_RESPONSE:
	case MessageType::DISCONNECT_MESSAGE:
	case MessageType::HEARTBEAT_REQUEST:
		break;
	default:
		Malformed("unsupported message type");
	}
	reader.ExpectEndObject();
	return message;
}

//===--------------------------------------------------------------------===//
// Errors
//===--------------------------------------------------------------------===//
struct ExceptionTypeEntry {
	const char *name;
	int code;
};

static constexpr ExceptionTypeEntry EXCEPTION_TYPES[] = {
    {"Invalid Input", DUCKDB_V2_ERROR_INPUT_INVALID},
    {"Invalid", DUCKDB_V2_ERROR_INPUT_INVALID},
    {"Out of Range", DUCKDB_V2_ERROR_INPUT_OUT_OF_RANGE},
    {"Object Size", DUCKDB_V2_ERROR_INPUT_OBJECT_SIZE},
    {"IO", DUCKDB_V2_ERROR_IO_GENERAL},
    {"File Not Found", DUCKDB_V2_ERROR_IO_FILE_NOT_FOUND},
    {"Network", DUCKDB_V2_ERROR_IO_NETWORK},
    {"HTTP", DUCKDB_V2_ERROR_IO_HTTP},
    {"Out of Memory", DUCKDB_V2_ERROR_RESOURCE_OUT_OF_MEMORY},
    {"Connection", DUCKDB_V2_ERROR_RESOURCE_CONNECTION},
    {"Dependency", DUCKDB_V2_ERROR_RESOURCE_DEPENDENCY},
    {"Missing Extension", DUCKDB_V2_ERROR_RESOURCE_MISSING_EXTENSION},
    {"Extension Autoloading", DUCKDB_V2_ERROR_RESOURCE_AUTOLOAD},
    {"Resource In Use", DUCKDB_V2_ERROR_RESOURCE_IN_USE},
    {"Conversion", DUCKDB_V2_ERROR_TYPE_CONVERSION},
    {"Unknown Type", DUCKDB_V2_ERROR_TYPE_UNKNOWN},
    {"Invalid type", DUCKDB_V2_ERROR_TYPE_INVALID},
    {"Mismatch Type", DUCKDB_V2_ERROR_TYPE_MISMATCH},
    {"Decimal", DUCKDB_V2_ERROR_TYPE_DECIMAL},
    {"Divide by Zero", DUCKDB_V2_ERROR_TYPE_DIVIDE_BY_ZERO},
    {"Parser", DUCKDB_V2_ERROR_QUERY_PARSER},
    {"Syntax", DUCKDB_V2_ERROR_QUERY_SYNTAX},
    {"Binder", DUCKDB_V2_ERROR_QUERY_BINDER},
    {"Planner", DUCKDB_V2_ERROR_QUERY_PLANNER},
    {"Optimizer", DUCKDB_V2_ERROR_QUERY_OPTIMIZER},
    {"Expression", DUCKDB_V2_ERROR_QUERY_EXPRESSION},
    {"Executor", DUCKDB_V2_ERROR_QUERY_EXECUTOR},
    {"Scheduler", DUCKDB_V2_ERROR_QUERY_SCHEDULER},
    {"Not implemented", DUCKDB_V2_ERROR_QUERY_NOT_IMPLEMENTED},
    {"Parameter Not Resolved", DUCKDB_V2_ERROR_QUERY_PARAMETER_NOT_RESOLVED},
    {"Parameter Not Allowed", DUCKDB_V2_ERROR_QUERY_PARAMETER_NOT_ALLOWED},
    {"Catalog", DUCKDB_V2_ERROR_DATABASE_CATALOG},
    {"TransactionContext", DUCKDB_V2_ERROR_DATABASE_TRANSACTION},
    {"Constraint", DUCKDB_V2_ERROR_DATABASE_CONSTRAINT},
    {"Index", DUCKDB_V2_ERROR_DATABASE_INDEX},
    {"Sequence", DUCKDB_V2_ERROR_DATABASE_SEQUENCE},
    {"Stat", DUCKDB_V2_ERROR_DATABASE_STATISTICS},
    {"Serialization", DUCKDB_V2_ERROR_DATABASE_SERIALIZATION},
    {"Data Corruption", DUCKDB_V2_ERROR_DATABASE_CORRUPTION},
    {"Settings", DUCKDB_V2_ERROR_CONFIGURATION_SETTINGS},
    {"Invalid Configuration", DUCKDB_V2_ERROR_CONFIGURATION_INVALID},
    {"Permission", DUCKDB_V2_ERROR_CONFIGURATION_PERMISSION},
    {"INTERNAL", DUCKDB_V2_ERROR_RUNTIME_INTERNAL},
    {"FATAL", DUCKDB_V2_ERROR_RUNTIME_FATAL},
    {"INTERRUPT", DUCKDB_V2_ERROR_RUNTIME_INTERRUPT},
    {"NullPointer", DUCKDB_V2_ERROR_RUNTIME_NULL_POINTER},
};

int ErrorCodeForExceptionType(std::string_view exception_type) {
	for (auto &entry : EXCEPTION_TYPES) {
		if (exception_type == entry.name) {
			return entry.code;
		}
	}
	return DUCKDB_V2_ERROR_INPUT_INVALID;
}

std::string ExceptionTypeForErrorCode(int code) {
	for (auto &entry : EXCEPTION_TYPES) {
		if (entry.code == code) {
			return entry.name;
		}
	}
	return "Invalid Input";
}

void ThrowRemoteError(const Message &error) {
	auto code = ErrorCodeForExceptionType(error.exception_type);
	auto message = error.error_message;
	if (code == DUCKDB_V2_ERROR_RUNTIME_INTERNAL || code == DUCKDB_V2_ERROR_RUNTIME_FATAL) {
		// the verdict is about the server: it must not invalidate this database
		message = error.exception_type + " Error on the Quack server: " + message;
		code = DUCKDB_V2_ERROR_INPUT_INVALID;
	}
	throw Exception(code, message, message);
}

Message ErrorFromException(const std::exception &ex) {
	if (auto api_error = dynamic_cast<const Exception *>(&ex)) {
		auto message = api_error->GetRawMessage().empty() ? std::string(api_error->what()) : api_error->GetRawMessage();
		return Message::Error(std::move(message), ExceptionTypeForErrorCode(api_error->GetCode()));
	}
	return Message::Error(ex.what(), "Invalid Input");
}

} // namespace quack
