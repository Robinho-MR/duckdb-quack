//===----------------------------------------------------------------------===//
// The Quack log type: one structured row per request, written by the client and
// the server
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_wire.hpp"

#include "duckdb_cpp.hpp"

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace quack {

using duckdb::cxx::idx_t;

constexpr const char *QUACK_LOG_TYPE = "Quack";
constexpr duckdb::cxx::LogLevel QUACK_LOG_LEVEL = duckdb::cxx::LogLevel::LOG_DEBUG;
//! A connection id longer than this is cut in the log
constexpr idx_t QUACK_LOG_MAX_CONNECTION_ID_BYTES = 64;

//! What the log row of one request records
struct RequestLogRecord {
	//! INVALID until the request was decoded
	MessageType message_type = MessageType::INVALID;
	std::string connection_id;
	//! Server rows only
	std::string client_id_hash;
	std::optional<uint64_t> client_query_id;
	std::string query;
	//! Client rows only: the server the request went to
	std::string server;
	int64_t duration_ms = 0;
	MessageType response_type = MessageType::INVALID;
	std::string error;
	//! Server rows only: where the request came from
	std::string client_address;

	//! Client rows only: the HTTP request a request went out with, for the row of
	//! the HTTP log type
	bool http_sent = false;
	int64_t http_start_micros = 0;
	int64_t http_duration_us = 0;
	idx_t http_body_length = 0;
	//! The extra headers the request went out with
	std::vector<std::pair<std::string, std::string>> http_headers;
};

//! Registers the Quack log type, whose entries duckdb_logs_parsed('Quack')
//! reads
void RegisterQuackLogType(duckdb::cxx::Extension &extension, duckdb::cxx::Factory &factory);
//! Whether logging is enabled at all, so that a request can skip building its
//! log row
bool QuackLoggingEnabled(const duckdb::cxx::Config &config);
bool QuackLoggingEnabled(const duckdb::cxx::InstanceRef &instance);
//! The text of a log row: a value of the log type's STRUCT
std::string QuackLogMessage(duckdb::cxx::Factory &factory, const RequestLogRecord &record);
//! Writes the log row. Never throws: logging must not change the outcome of a
//! request.
void WriteQuackLog(duckdb::cxx::Context &context, const RequestLogRecord &record);
//! At database scope, from threads that run no query, with the current log
//! configuration
void WriteQuackLog(const duckdb::cxx::InstanceRef &instance, duckdb::cxx::Factory &factory,
                   const RequestLogRecord &record);
//! Milliseconds of a steady clock, for the duration of a request
int64_t QuackNowMillis();
//! Microseconds since the epoch
int64_t QuackEpochMicros();

} // namespace quack
