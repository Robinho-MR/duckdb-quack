#include "quack_catalog.hpp"

#include "quack_server.hpp"

#include <atomic>
#include <chrono>
#include <deque>
#include <algorithm>
#include <exception>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <unordered_map>

namespace quack {

using namespace duckdb::cxx;

class QuackSchema;

//! The server's catalog as one load saw it. The schemas form a tree that
//! mirrors the server: a nested schema is nested here as well, and a catalog of
//! the server other than its default one is a top-level schema holding that
//! catalog's schemas.
struct CatalogSnapshot {
	//! Every schema, at every level, parents before the schemas nested in them
	std::vector<std::unique_ptr<QuackSchema>> schemas;
	//! The top-level schemas
	std::unordered_map<std::string, QuackSchema *> by_name;
};

//! A qualified name as the server resolves it
static std::string RemoteName(const std::vector<std::string> &path) {
	std::string result;
	for (auto &part : path) {
		result += (result.empty() ? "" : ".") + SqlIdentifier(part);
	}
	return result;
}

//===--------------------------------------------------------------------===//
// Tables and views
//===--------------------------------------------------------------------===//
class QuackTable final : public VirtualTableEntry {
public:
	QuackTable(VirtualSchemaEntry &schema, const VirtualTableInfo &info, QuackDatabase &database,
	           std::string remote_name)
	    : VirtualTableEntry(schema, info), database(database), remote_name(std::move(remote_name)) {
	}

	void BindScan(ScanBindInput &input) override {
		RemoteScanBindData bind;
		bind.connection = database.GetConnection();
		bind.remote_table = remote_name;
		bind.column_count = GetColumnCount();
		input.SetBindData<RemoteScanBindData>(std::move(bind));
	}

	std::unique_ptr<VirtualTableModification> BeginModification(ModifyBeginInput &input) override;

	const std::string &RemoteTableName() const {
		return remote_name;
	}

private:
	QuackDatabase &database;
	std::string remote_name;
};

class QuackView final : public VirtualViewEntry {
public:
	QuackView(VirtualSchemaEntry &schema, const VirtualViewInfo &info) : VirtualViewEntry(schema, info) {
	}
};

class QuackMacro final : public VirtualFunctionEntry {
public:
	QuackMacro(VirtualSchemaEntry &schema, const std::string &sql) : VirtualFunctionEntry(schema, sql) {
	}
};

//===--------------------------------------------------------------------===//
// Schemas
//===--------------------------------------------------------------------===//
class QuackSchema final : public VirtualSchemaEntry {
public:
	QuackSchema(QuackDatabase &database, const std::string &name)
	    : VirtualSchemaEntry(database, name), database(database), remote_path {name} {
	}
	QuackSchema(QuackSchema &parent, const std::string &name)
	    : VirtualSchemaEntry(parent, name), database(parent.database), remote_path(parent.remote_path) {
		remote_path.push_back(name);
	}

	//! The schema nested in this one under `name`, or null
	QuackSchema *FindChild(const std::string &child_name) const {
		auto entry = children.find(Lower(child_name));
		return entry == children.end() ? nullptr : entry->second;
	}
	void AddChild(QuackSchema &child) {
		children[Lower(std::string(child.GetName()))] = &child;
	}
	//! The schema as the server names it: the local schema path, which mirrors
	//! the server's
	std::string RemoteSchemaName() const {
		return RemoteName(remote_path);
	}
	//! The schema path as an error message shows it
	std::string DisplayName() const {
		std::string result;
		for (auto &part : remote_path) {
			result += (result.empty() ? "" : ".") + part;
		}
		return result;
	}
	//! An entry of this schema as the server names it
	std::string RemoteEntryName(const std::string &entry_name) const {
		auto path = remote_path;
		path.push_back(entry_name);
		return RemoteName(path);
	}

	VirtualCatalogEntry *FindTable(TableFindInput &input) override {
		auto entry = entries.find(Lower(std::string(input.GetName())));
		return entry == entries.end() ? nullptr : entry->second;
	}

	void ListTables(TableListInput &input) override {
		if (input.GetKind() == TableListInput::Kind::TABLE) {
			for (auto &entry : tables) {
				input.Add(*entry);
			}
			return;
		}
		for (auto &entry : views) {
			input.Add(*entry);
		}
	}

	VirtualFunctionEntry *FindFunction(FunctionFindInput &input) override {
		if (input.GetKind() != FunctionNamespace::TABLE || !CIEquals(std::string(input.GetName()), "query")) {
			return nullptr;
		}
		std::lock_guard<std::mutex> guard(lock);
		if (!query_macro) {
			// the query runs on the server as given
			query_macro =
			    std::make_unique<QuackMacro>(*this, "CREATE MACRO query(remote_sql_query) AS TABLE FROM "
			                                        "quack_query_by_name(" +
			                                            SqlString(database.GetName()) + ", remote_sql_query)");
		}
		return query_macro.get();
	}

	void ListFunctions(FunctionListInput &input) override {
		if (input.GetKind() != FunctionNamespace::TABLE) {
			return;
		}
		std::lock_guard<std::mutex> guard(lock);
		if (query_macro) {
			input.Add(*query_macro);
		}
	}

	VirtualTableEntry &CreateTable(TableCreateInput &input) override;
	VirtualViewEntry &CreateView(ViewCreateInput &input) override;
	void DropTable(VirtualTableEntry &table, TableDropInput &input) override;
	void DropView(VirtualViewEntry &view, ViewDropInput &input) override;

	void AddTable(std::unique_ptr<QuackTable> table) {
		entries[Lower(std::string(table->GetName()))] = table.get();
		tables.push_back(std::move(table));
	}
	void AddView(std::unique_ptr<QuackView> view) {
		entries[Lower(std::string(view->GetName()))] = view.get();
		views.push_back(std::move(view));
	}

private:
	QuackDatabase &database;
	std::vector<std::string> remote_path;
	std::unordered_map<std::string, QuackSchema *> children;
	std::unordered_map<std::string, VirtualCatalogEntry *> entries;
	std::vector<std::unique_ptr<QuackTable>> tables;
	std::vector<std::unique_ptr<QuackView>> views;
	std::mutex lock;
	std::unique_ptr<QuackMacro> query_macro;
	//! Entries created by this connection's DDL, kept alive until the database is
	//! detached
	std::vector<std::unique_ptr<VirtualCatalogEntry>> created;

public:
	std::vector<std::unique_ptr<VirtualCatalogEntry>> &Created() {
		return created;
	}
};

//===--------------------------------------------------------------------===//
// Transactions
//===--------------------------------------------------------------------===//
QuackTransaction::QuackTransaction(QuackDatabase &database)
    : database(database), start_version(database.InvalidatedVersion()) {
}

void QuackTransaction::ForceStart(Context &context) {
	std::lock_guard<std::mutex> guard(lock);
	if (started || finished) {
		return;
	}
	started = true;
	database.GetConnection()->Query(context, "BEGIN TRANSACTION");
}

RemoteResult QuackTransaction::Query(Context &context, const std::string &sql) {
	ForceStart(context);
	return database.GetConnection()->Query(context, sql);
}

void QuackTransaction::Commit(Context &context) {
	std::lock_guard<std::mutex> guard(lock);
	if (started && !finished) {
		finished = true;
		try {
			database.GetConnection()->Query(context, "COMMIT");
		} catch (...) {
			database.InvalidateIfChangedSince(start_version);
			throw;
		}
	}
}

void QuackTransaction::Rollback(Context &context) {
	std::lock_guard<std::mutex> guard(lock);
	if (started && !finished) {
		finished = true;
		// the catalog this transaction saw may hold its undone DDL
		database.InvalidateIfChangedSince(start_version);
		database.GetConnection()->Query(context, "ROLLBACK");
	}
}

void QuackTransaction::Retain(std::shared_ptr<CatalogSnapshot> snapshot) {
	std::lock_guard<std::mutex> guard(lock);
	if (snapshots.empty() || snapshots.back() != snapshot) {
		snapshots.push_back(std::move(snapshot));
	}
}

static QuackTransaction &Transaction(detail::VirtualCatalogInput &input) {
	return input.GetTransaction().Cast<QuackTransaction>();
}

//===--------------------------------------------------------------------===//
// Inserts
//===--------------------------------------------------------------------===//
//! An insert streams its batches to the statement that reads them on the
//! server. The engine's batches are taken in the order of their batch index: a
//! batch waits until the batches before it were taken, and gets the next dense
//! index of the stream then. Sender threads send the batches; a sink waits for
//! them when too much is buffered.
class QuackInsert final : public VirtualTableModification {
public:
	QuackInsert(Context &context, std::shared_ptr<ClientConnection> connection, std::string stream_id, QueryUuid uuid,
	            bool ordered)
	    : connection(std::move(connection)), stream_id(std::move(stream_id)), uuid(uuid), ordered(ordered),
	      query_id(context.GetQueryId()) {
		auto &config = context.GetConfig();
		budget_bytes = GetUBigintSetting(config, "quack_rebalance_buffer_bytes", 64 * 1024 * 1024);
		debug_drop_batch = GetUBigintSetting(config, "quack_debug_drop_batch", 0);
		debug_duplicate_sends = GetUBigintSetting(config, "quack_debug_duplicate_sends", 0) > 0;
		debug_send_delay_ms = GetUBigintSetting(config, "quack_debug_send_delay_ms", 0);
		for (idx_t i = 0; i < SENDER_COUNT; i++) {
			senders.emplace_back([this] { SendLoop(); });
		}
	}

	~QuackInsert() override {
		Stop();
	}

	void Sink(SinkInput &input) override {
		FlushLogs(input.GetContext());
		RethrowSendError();
		auto batch = input.GetBatchIndex();
		{
			std::unique_lock<std::mutex> guard(lock);
			if (ordered && batch) {
				// a sink's minimum is that of its last batch change: the largest one
				// any sink saw is the current one. What lies below it can go out, or a
				// wait for the budget would never end.
				observed_minimum = std::max(observed_minimum, batch->second);
				ReleaseCompleteBatches(observed_minimum);
			}
			bool needed = !ordered || !batch || batch->first <= observed_minimum;
			if (budget_bytes > 0 && buffered_bytes >= budget_bytes && !needed) {
				// too much waits for the network: let the sends catch up before taking
				// more
				guard.unlock();
				input.AddTask([this] {
					std::unique_lock<std::mutex> wait_guard(lock);
					cv.wait_for(wait_guard, std::chrono::milliseconds(50),
					            [&] { return buffered_bytes < budget_bytes || send_error; });
				});
				return;
			}
		}
		auto chunk = input.GetChunk();
		if (chunk.GetRowCount() == 0) {
			return;
		}
		auto serialized = chunk.Serialize(WIRE_STORAGE_VERSION);
		std::lock_guard<std::mutex> guard(lock);
		buffered_bytes += serialized.size();
		if (!ordered || !batch) {
			Enqueue(std::move(serialized));
		} else {
			pending[batch->first].push_back(std::move(serialized));
			observed_minimum = std::max(observed_minimum, batch->second);
			ReleaseCompleteBatches(observed_minimum);
		}
		cv.notify_all();
	}

	void Finalize(FinalizeInput &input) override {
		{
			std::lock_guard<std::mutex> guard(lock);
			for (auto &entry : pending) {
				for (auto &chunk : entry.second) {
					Enqueue(std::move(chunk));
				}
			}
			pending.clear();
			draining = true;
		}
		cv.notify_all();
		{
			std::unique_lock<std::mutex> guard(lock);
			cv.wait(guard, [&] { return (queue.empty() && in_flight == 0) || send_error; });
		}
		Stop();
		FlushLogs(input.GetContext());
		RethrowSendError();
		Message terminal(MessageType::SEND_DATA_REQUEST);
		terminal.stream_id = stream_id;
		terminal.total_batches = next_index - 1;
		connection->Request(std::move(terminal), &input.GetContext());
		std::vector<DataChunk> chunks;
		connection->FetchRemaining(input.GetContext(), uuid, chunks);
		idx_t count = 0;
		for (auto &chunk : chunks) {
			if (chunk.GetRowCount() > 0 && chunk.GetVectorCount() > 0) {
				count += static_cast<idx_t>(chunk.GetVector(0).GetValue(0).Get<int64_t>());
			}
		}
		input.SetRowCount(count);
	}

private:
	static constexpr idx_t SENDER_COUNT = 4;
	//! The largest minimum batch index a sink reported
	idx_t observed_minimum = 0;

	//! Writes the log rows of the sends, which the sender threads cannot write
	//! without a context
	void FlushLogs(Context &context) {
		std::vector<RequestLogRecord> records;
		{
			std::lock_guard<std::mutex> guard(lock);
			records = std::move(pending_logs);
			pending_logs.clear();
		}
		if (records.empty() || !QuackLoggingEnabled(context.GetConfig())) {
			return;
		}
		for (auto &record : records) {
			WriteQuackLog(context, record);
		}
	}

	//! Every batch below the minimum is complete: they go out in their order.
	//! Requires `lock`.
	void ReleaseCompleteBatches(idx_t minimum) {
		bool released = false;
		while (!pending.empty() && pending.begin()->first < minimum) {
			for (auto &entry : pending.begin()->second) {
				Enqueue(std::move(entry));
			}
			pending.erase(pending.begin());
			released = true;
		}
		if (released) {
			cv.notify_all();
		}
	}

	void Enqueue(std::string chunk) {
		queue.emplace_back(next_index++, std::move(chunk));
	}

	void RethrowSendError() {
		std::lock_guard<std::mutex> guard(lock);
		if (send_error) {
			std::rethrow_exception(send_error);
		}
	}

	void Stop() {
		{
			std::lock_guard<std::mutex> guard(lock);
			stopping = true;
		}
		cv.notify_all();
		for (auto &sender : senders) {
			if (sender.joinable()) {
				sender.join();
			}
		}
		senders.clear();
	}

	void SendLoop() {
		std::mt19937_64 random(std::random_device {}());
		std::unique_lock<std::mutex> guard(lock);
		while (true) {
			cv.wait(guard, [&] { return stopping || !queue.empty(); });
			if (queue.empty()) {
				return;
			}
			auto entry = std::move(queue.front());
			queue.pop_front();
			in_flight++;
			guard.unlock();
			std::exception_ptr error;
			try {
				if (debug_send_delay_ms > 0) {
					std::this_thread::sleep_for(std::chrono::milliseconds(random() % (debug_send_delay_ms + 1)));
				}
				if (entry.first != debug_drop_batch) {
					for (idx_t attempt = 0; attempt < (debug_duplicate_sends ? 2 : 1); attempt++) {
						Message send(MessageType::SEND_DATA_REQUEST);
						send.stream_id = stream_id;
						send.batch_index = entry.first;
						send.client_query_id = query_id;
						send.chunks.push_back(entry.second);
						RequestLogRecord record;
						auto keep_log = [&]() {
							if (record.message_type != MessageType::INVALID) {
								std::lock_guard<std::mutex> log_guard(lock);
								pending_logs.push_back(std::move(record));
							}
						};
						try {
							connection->Request(std::move(send), nullptr, &record);
						} catch (...) {
							keep_log();
							throw;
						}
						keep_log();
					}
				}
			} catch (...) {
				error = std::current_exception();
			}
			guard.lock();
			in_flight--;
			buffered_bytes -= entry.second.size();
			if (error && !send_error) {
				send_error = error;
			}
			cv.notify_all();
		}
	}

	std::shared_ptr<ClientConnection> connection;
	std::string stream_id;
	QueryUuid uuid;
	bool ordered;
	std::optional<idx_t> query_id;
	idx_t budget_bytes;
	uint64_t debug_drop_batch;
	bool debug_duplicate_sends;
	uint64_t debug_send_delay_ms;

	std::mutex lock;
	std::condition_variable cv;
	std::map<idx_t, std::vector<std::string>> pending;
	std::deque<std::pair<uint64_t, std::string>> queue;
	uint64_t next_index = 1;
	idx_t buffered_bytes = 0;
	idx_t in_flight = 0;
	bool draining = false;
	bool stopping = false;
	//! The first failure of a send, rethrown with its type: the server answers
	//! with the statement's error
	std::exception_ptr send_error;
	std::vector<RequestLogRecord> pending_logs;
	std::vector<std::thread> senders;
};

std::unique_ptr<VirtualTableModification> QuackTable::BeginModification(ModifyBeginInput &input) {
	if (input.GetKind() != Modification::INSERT_ROWS) {
		throw NotImplementedException("Only INSERT is supported for Quack tables outside of remote pushdown");
	}
	if (input.IsReturning()) {
		throw NotImplementedException("RETURNING not yet supported for QUACK_INSERT");
	}
	auto &context = input.GetContext();
	std::string columns;
	std::string prototype;
	for (idx_t i = 0; i < input.GetColumnCount(); i++) {
		auto column = input.GetColumnIndex(i);
		columns += (i == 0 ? "" : ", ") + SqlIdentifier(std::string(GetColumnName(column)));
		prototype +=
		    (i == 0 ? "" : ", ") + std::string("col") + std::to_string(i) + " " + GetColumnType(column).ToText();
	}
	auto ordered = input.PreservesOrder();
	auto stream_id = RandomToken();
	auto sql = "INSERT INTO " + remote_name + " (" + columns + ") SELECT * FROM scan_data_from_quack_client(" +
	           SqlString(stream_id) + ", NULL::STRUCT(" + prototype + "), ordered := " + (ordered ? "true" : "false") +
	           ")";
	auto &transaction = Transaction(input);
	if (!context.IsAutoCommit()) {
		transaction.ForceStart(context);
	}
	auto uuid = QueryUuid::Random();
	// the statement waits for the batches, so it has no rows to answer with
	Message prepare(MessageType::PREPARE_REQUEST);
	prepare.sql_query = sql;
	prepare.query_uuid = uuid;
	prepare.inline_rows = 0;
	auto response = database.GetConnection()->Request(std::move(prepare), &context);
	input.SetMaxThreads(8);
	return std::make_unique<QuackInsert>(context, database.GetConnection(), stream_id, response.query_uuid, ordered);
}

//===--------------------------------------------------------------------===//
// DDL
//===--------------------------------------------------------------------===//
VirtualTableEntry &QuackSchema::CreateTable(TableCreateInput &input) {
	auto &transaction = Transaction(input);
	auto &context = input.GetContext();
	transaction.Query(context, std::string(input.GetSQL()));
	database.Invalidate();
	VirtualTableInfo info {std::string(input.GetName())};
	for (idx_t i = 0; i < input.GetColumnCount(); i++) {
		info.AddColumn(std::string(input.GetColumnName(i)), input.GetColumnType(i));
	}
	info.SetScanFunction(database.GetScanFunction());
	auto table = std::make_unique<QuackTable>(*this, info, database, RemoteEntryName(std::string(input.GetName())));
	auto &result = *table;
	std::lock_guard<std::mutex> guard(lock);
	created.push_back(std::move(table));
	return result;
}

VirtualViewEntry &QuackSchema::CreateView(ViewCreateInput &input) {
	auto &transaction = Transaction(input);
	auto &context = input.GetContext();
	transaction.Query(context, std::string(input.GetSQL()));
	database.Invalidate();
	auto view_name = std::string(input.GetName());
	VirtualViewInfo info(view_name, "FROM quack_query_by_name(" + SqlString(database.GetName()) + ", " +
	                                    SqlString("FROM " + RemoteEntryName(view_name)) + ")");
	auto view = std::make_unique<QuackView>(*this, info);
	auto &result = *view;
	std::lock_guard<std::mutex> guard(lock);
	created.push_back(std::move(view));
	return result;
}

void QuackSchema::DropTable(VirtualTableEntry &table, TableDropInput &input) {
	auto &context = input.GetContext();
	Transaction(input).Query(context, "DROP TABLE " + table.Cast<QuackTable>().RemoteTableName() +
	                                      (input.IsCascade() ? " CASCADE" : ""));
	database.Invalidate();
}

void QuackSchema::DropView(VirtualViewEntry &view, ViewDropInput &input) {
	auto &context = input.GetContext();
	Transaction(input).Query(context, "DROP VIEW " + RemoteEntryName(std::string(view.GetName())) +
	                                      (input.IsCascade() ? " CASCADE" : ""));
	database.Invalidate();
}

//===--------------------------------------------------------------------===//
// The database
//===--------------------------------------------------------------------===//
static bool IsBarePath(const std::string &path) {
	auto trimmed = Trim(path);
	return trimmed.empty() || trimmed == "quack:" || trimmed == "quack://";
}

static std::optional<Value> Option(VirtualCatalog::AttachInput &input, const char *name) {
	auto value = input.GetOption(name);
	if (!value || value->IsNull()) {
		return std::nullopt;
	}
	return value;
}

static std::shared_ptr<ClientConnection> ConnectForAttach(VirtualCatalog::AttachInput &input) {
	auto &context = input.GetContext();
	if (input.IsReadOnly()) {
		throw NotImplementedException("READ_ONLY is not currently supported for Quack databases - attach \"" +
		                              std::string(input.GetName()) +
		                              "\" without the READ_ONLY option, or with (READ_WRITE)");
	}
	static const char *KNOWN_OPTIONS[] = {"token",           "secret",    "disable_ssl",
	                                      "ssl_fingerprint", "client_id", "heartbeat_timeout"};
	for (auto &option : input.GetOptionNames()) {
		bool known = false;
		for (auto name : KNOWN_OPTIONS) {
			known = known || CIEquals(std::string(option), name);
		}
		if (!known) {
			throw BinderException("Unrecognized option for attach \"" + Lower(std::string(option)) + "\"");
		}
	}
	auto path = std::string(input.GetPath());
	auto uri = path.rfind("quack:", 0) == 0 ? path : "quack:" + path;
	auto token = Option(input, "token");
	auto secret_name = Option(input, "secret");
	if (token && secret_name) {
		throw InvalidInputException("Cannot specify both token and secret - the secret supplies the token");
	}
	auto bare = IsBarePath(path) || IsBarePath(uri);
	std::optional<Secret> secret;
	if (!token && (secret_name || bare)) {
		secret =
		    FindQuackSecret(context, secret_name ? std::optional<std::string>(secret_name->ToText()) : std::nullopt,
		                    bare ? "quack:" : uri, bare);
	}
	if (bare) {
		auto endpoint = secret ? GetSecretEndpoint(*secret) : std::nullopt;
		uri = endpoint ? *endpoint : "quack:localhost";
	}
	QuackUri initial(uri);
	auto enable_ssl = !initial.IsLocal();
	auto disable_ssl = Option(input, "disable_ssl");
	if (disable_ssl) {
		enable_ssl = !disable_ssl->Cast(context.GetFactory(), context.GetFactory().ParseType("BOOLEAN")).Get<bool>();
	}
	std::string fingerprint;
	if (auto option = Option(input, "ssl_fingerprint")) {
		fingerprint = option->ToText();
	} else if (secret) {
		fingerprint = GetSecretFingerprint(*secret);
	}
	if (!fingerprint.empty()) {
		if (!enable_ssl && disable_ssl) {
			throw InvalidInputException("ssl_fingerprint pins the server's TLS "
			                            "certificate and cannot be combined "
			                            "with disable_ssl");
		}
		enable_ssl = true;
	}
	std::string token_text;
	if (token) {
		token_text = token->ToText();
	} else if (secret) {
		token_text = GetSecretToken(*secret);
	}
	auto client_id = ClientConnection::ResolveClientId(context, Option(input, "client_id"));
	auto heartbeat = ClientConnection::ResolveHeartbeatTimeout(context, Option(input, "heartbeat_timeout"));
	QuackUri server_uri(uri, enable_ssl);
	if (!fingerprint.empty()) {
		server_uri.SetSslFingerprint(fingerprint);
	}
	return ClientConnection::Connect(context, server_uri, token_text, client_id, heartbeat);
}

QuackDatabase::QuackDatabase(VirtualCatalog::AttachInput &input)
    : VirtualDatabase(input), name(input.GetName()), state(input.GetUserData<QuackStateRef>().state),
      connection(ConnectForAttach(input)) {
	auto &context = input.GetContext();
	scan_function = std::make_unique<VirtualScanFunction>(*this, CreateRemoteTableScan(context.GetFactory()));
	// the quack: URI of the server, as duckdb_databases() shows it
	input.SetPath(connection->Uri().Uri());
	input.EnableQueryPushdown();
	input.EnableStatementPushdown();
	input.EnableConnect();
	// the whole catalog loads up front, so a table that does not bind fails the
	// ATTACH
	auto loaded_snapshot = Load(context);
	std::lock_guard<std::mutex> guard(lock);
	snapshot = loaded_snapshot;
	all_snapshots.push_back(loaded_snapshot);
	loaded_version = invalidated_version;
}

QuackDatabase::~QuackDatabase() {
}

QuackDatabase &QuackDatabase::Get(Context &context, const std::string &name) {
	auto database = VirtualCatalog::FindDatabase(context, QUACK_CATALOG_TYPE, name);
	if (!database) {
		throw BinderException("Failed to find attached database \"" + name + "\" of type quack");
	}
	return database->Cast<QuackDatabase>();
}

QuackTransaction &QuackDatabase::GetTransaction(Context &context, QuackDatabase &database) {
	return database.VirtualDatabase::GetTransaction(context, false).Cast<QuackTransaction>();
}

bool QuackDatabase::ServesInProcess() {
	std::lock_guard<std::mutex> guard(state->lock);
	return !state->servers.empty();
}

void QuackDatabase::Invalidate() {
	std::lock_guard<std::mutex> guard(lock);
	invalidated_version++;
}

void QuackDatabase::InvalidateIfChangedSince(uint64_t version) {
	std::lock_guard<std::mutex> guard(lock);
	if (invalidated_version != version) {
		invalidated_version++;
	}
}

uint64_t QuackDatabase::InvalidatedVersion() {
	std::lock_guard<std::mutex> guard(lock);
	return invalidated_version;
}

std::shared_ptr<CatalogSnapshot> QuackDatabase::GetSnapshot(Context &context) {
	// a statement the server runs for this very connection cannot ask the server
	// again: it waits for itself
	auto session = Server::CurrentSession();
	bool own_connection = session && session->id == connection->ConnectionId();
	bool may_reenter = session || ServesInProcess();
	std::unique_lock<std::mutex> guard(lock);
	while (loaded_version != invalidated_version) {
		if (loading) {
			if (may_reenter) {
				// the loader's query may run in this very process and look at this
				// database: it gets what is loaded
				break;
			}
			// another caller loads: wait for it, and load again if it failed
			load_done.wait(guard, [&] { return !loading; });
			continue;
		}
		if (own_connection) {
			throw InvalidInputException("A statement cannot route back through its own connection "
			                            "(database " +
			                            connection->Uri().Uri() +
			                            " is attached through the connection this statement runs for)");
		}
		auto target = invalidated_version;
		loading = true;
		guard.unlock();
		std::shared_ptr<CatalogSnapshot> fresh;
		std::exception_ptr failure;
		try {
			fresh = Load(context);
		} catch (...) {
			failure = std::current_exception();
		}
		guard.lock();
		loading = false;
		load_done.notify_all();
		if (failure) {
			std::rethrow_exception(failure);
		}
		snapshot = fresh;
		all_snapshots.push_back(fresh);
		loaded_version = target;
	}
	return snapshot;
}

static std::string Text(const DataChunk &chunk, idx_t column, idx_t row) {
	auto value = chunk.GetVector(column).GetValue(row);
	return value.IsNull() ? std::string() : value.ToText();
}

//! The PRIMARY KEY, UNIQUE and CHECK constraints of a CREATE TABLE as the
//! server writes it, as table constraints: those of its columns and those of
//! the table. The server enforces the foreign keys, which are left out.
static std::vector<std::string> ParseConstraints(const Connection &client, const std::string &sql) {
	struct Piece {
		std::string text;
		idx_t start;
		idx_t end;
		//! '(', ')' or ',' for punctuation, 0 otherwise
		char punctuation;
	};
	std::vector<Piece> pieces;
	for (auto &token : client.Tokenize(sql).tokens) {
		if (token.type == TokenType::COMMENT) {
			continue;
		}
		auto lexeme = sql.substr(token.start, token.length);
		if (token.type != TokenType::OPERATOR) {
			pieces.push_back(Piece {lexeme, token.start, token.start + token.length, 0});
			continue;
		}
		// a run of punctuation, such as "((" or "),"
		for (idx_t i = 0; i < lexeme.size(); i++) {
			auto c = lexeme[i];
			char punctuation = c == '(' || c == ')' || c == ',' ? c : 0;
			pieces.push_back(Piece {lexeme.substr(i, 1), token.start + i, token.start + i + 1, punctuation});
		}
	}
	std::vector<std::string> result;
	auto is_word = [&](idx_t index, idx_t end, const char *word) {
		return index < end && pieces[index].punctuation == 0 && CIEquals(pieces[index].text, word);
	};
	// the parenthesized expression starting at `open`, or nothing
	auto parenthesized = [&](idx_t open, idx_t end) -> std::optional<std::pair<idx_t, idx_t>> {
		if (open >= end || pieces[open].punctuation != '(') {
			return std::nullopt;
		}
		int depth = 0;
		for (idx_t close = open; close < end; close++) {
			depth += pieces[close].punctuation == '(' ? 1 : pieces[close].punctuation == ')' ? -1 : 0;
			if (depth == 0) {
				return std::make_pair(open, close);
			}
		}
		return std::nullopt;
	};
	// one element of the column list: a column definition or a table constraint
	auto element = [&](idx_t begin, idx_t end) {
		if (begin >= end) {
			return;
		}
		auto first = begin;
		if (is_word(first, end, "CONSTRAINT")) {
			first += 2;
		}
		if (is_word(first, end, "PRIMARY") || is_word(first, end, "UNIQUE") || is_word(first, end, "CHECK")) {
			result.push_back(sql.substr(pieces[first].start, pieces[end - 1].end - pieces[first].start));
			return;
		}
		if (is_word(first, end, "FOREIGN")) {
			return;
		}
		auto &column = pieces[begin].text;
		int depth = 0;
		for (auto i = begin + 1; i < end; i++) {
			auto punctuation = pieces[i].punctuation;
			if (punctuation == '(' || punctuation == ')') {
				depth += punctuation == '(' ? 1 : -1;
				continue;
			}
			if (depth != 0) {
				continue;
			}
			if (is_word(i, end, "PRIMARY")) {
				result.push_back("PRIMARY KEY (" + column + ")");
			} else if (is_word(i, end, "UNIQUE")) {
				result.push_back("UNIQUE (" + column + ")");
			} else if (is_word(i, end, "CHECK")) {
				auto range = parenthesized(i + 1, end);
				if (range) {
					auto &open = pieces[range->first];
					result.push_back("CHECK " + sql.substr(open.start, pieces[range->second].end - open.start));
					i = range->second;
				}
			}
		}
	};
	idx_t i = 0;
	while (i < pieces.size() && pieces[i].punctuation != '(') {
		i++;
	}
	int depth = 0;
	idx_t element_start = i + 1;
	for (; i < pieces.size(); i++) {
		auto punctuation = pieces[i].punctuation;
		if (punctuation == '(') {
			depth++;
		} else if (punctuation == ')') {
			depth--;
			if (depth == 0) {
				element(element_start, i);
				break;
			}
		} else if (punctuation == ',' && depth == 1) {
			element(element_start, i);
			element_start = i + 1;
		}
	}
	return result;
}

//! Binds the CHECK constraints of a remote table on the client, as the original
//! binds the CREATE TABLE: a CHECK calling what only the server has fails the
//! ATTACH, instead of every INSERT into the table later
static void BindChecks(Connection &client, Factory &factory, const LogicalType &row_type,
                       const std::vector<std::string> &constraints) {
	std::vector<LogicalType> types;
	std::vector<std::string> names;
	for (idx_t c = 0; c < row_type.GetStructChildCount(); c++) {
		types.push_back(row_type.GetStructChildType(c));
		names.emplace_back(row_type.GetStructChildName(c));
	}
	std::optional<ColumnDataCollection> rows;
	for (auto &constraint : constraints) {
		if (constraint.size() < 5 || !CIEquals(constraint.substr(0, 5), "CHECK")) {
			continue;
		}
		if (!rows) {
			rows = factory.CreateColumnDataCollection(types);
		}
		auto statements = client.ParseSQL("SELECT " + constraint.substr(5) + " FROM __quack_check_row", false);
		auto statement = statements.Next();
		statement.AddCollection("__quack_check_row", *rows, names);
		client.Bind(statement);
	}
}

std::shared_ptr<CatalogSnapshot> QuackDatabase::Load(Context &context) {
	auto &factory = context.GetFactory();
	auto result = std::make_shared<CatalogSnapshot>();
	// every schema of every catalog of the server, with its parent; parents come
	// first
	auto schemas = connection->Query(context, "SELECT oid, database_name, schema_name, parent_schema_oid, "
	                                          "current_database() FROM duckdb_schemas() WHERE database_name NOT IN "
	                                          "('system', 'temp') ORDER BY (database_name = current_database()) DESC, "
	                                          "database_name, oid");
	struct RemoteSchema {
		std::string database;
		std::string name;
		std::optional<int64_t> parent;
	};
	std::map<int64_t, RemoteSchema> remote_schemas;
	std::vector<int64_t> order;
	std::string default_catalog;
	for (auto &chunk : schemas.chunks) {
		for (idx_t row = 0; row < chunk.GetRowCount(); row++) {
			auto oid = chunk.GetVector(0).GetValue(row).Get<int64_t>();
			auto parent = chunk.GetVector(3).GetValue(row);
			remote_schemas[oid] =
			    RemoteSchema {Text(chunk, 1, row), Text(chunk, 2, row),
			                  parent.IsNull() ? std::nullopt : std::optional<int64_t>(parent.Get<int64_t>())};
			order.push_back(oid);
			default_catalog = Text(chunk, 4, row);
		}
	}
	std::map<int64_t, QuackSchema *> by_oid;
	auto add_top_level = [&](const std::string &schema_name) -> QuackSchema & {
		auto entry = result->by_name.find(Lower(schema_name));
		if (entry != result->by_name.end()) {
			return *entry->second;
		}
		result->schemas.push_back(std::make_unique<QuackSchema>(*this, schema_name));
		auto &schema = *result->schemas.back();
		result->by_name[Lower(schema_name)] = &schema;
		return schema;
	};
	auto add_child = [&](QuackSchema &parent, const std::string &schema_name) -> QuackSchema & {
		auto existing = parent.FindChild(schema_name);
		if (existing) {
			return *existing;
		}
		result->schemas.push_back(std::make_unique<QuackSchema>(parent, schema_name));
		auto &schema = *result->schemas.back();
		parent.AddChild(schema);
		return schema;
	};
	// a schema is registered after its parent, whatever order the server lists
	// them in
	std::function<QuackSchema *(int64_t)> resolve = [&](int64_t oid) -> QuackSchema * {
		auto known = by_oid.find(oid);
		if (known != by_oid.end()) {
			return known->second;
		}
		auto entry = remote_schemas.find(oid);
		if (entry == remote_schemas.end()) {
			return nullptr;
		}
		auto &remote = entry->second;
		QuackSchema *schema;
		if (remote.parent) {
			auto parent = resolve(*remote.parent);
			if (!parent) {
				return nullptr;
			}
			schema = &add_child(*parent, remote.name);
		} else if (CIEquals(remote.database, default_catalog)) {
			schema = &add_top_level(remote.name);
		} else {
			// a catalog other than the server's default one is a schema holding the
			// catalog's schemas, so that schemas of the same name in different
			// catalogs stay apart
			schema = &add_child(add_top_level(remote.database), remote.name);
		}
		by_oid[oid] = schema;
		return schema;
	};
	for (auto oid : order) {
		resolve(oid);
	}
	auto relations = connection->Query(context, "SELECT schema_oid, table_oid, table_name, 'table', sql FROM "
	                                            "duckdb_tables() WHERE database_name NOT IN ('system', 'temp') "
	                                            "UNION ALL SELECT schema_oid, view_oid, view_name, 'view', NULL "
	                                            "FROM duckdb_views() WHERE database_name NOT IN ('system', 'temp') "
	                                            "AND NOT internal");
	struct Relation {
		QuackSchema *schema;
		int64_t oid;
		std::string name;
		std::string sql;
	};
	std::vector<Relation> tables;
	for (auto &chunk : relations.chunks) {
		for (idx_t row = 0; row < chunk.GetRowCount(); row++) {
			auto schema_entry = by_oid.find(chunk.GetVector(0).GetValue(row).Get<int64_t>());
			if (schema_entry == by_oid.end()) {
				continue;
			}
			auto &schema = *schema_entry->second;
			auto relation_name = Text(chunk, 2, row);
			if (Text(chunk, 3, row) == "view") {
				// the view runs on the server: its definition can refer to whatever the
				// server has
				VirtualViewInfo info(relation_name, "FROM quack_query_by_name(" + SqlString(name) + ", " +
				                                        SqlString("FROM " + schema.RemoteEntryName(relation_name)) +
				                                        ")");
				schema.AddView(std::make_unique<QuackView>(schema, info));
			} else {
				tables.push_back(Relation {&schema, chunk.GetVector(1).GetValue(row).Get<int64_t>(), relation_name,
				                           Text(chunk, 4, row)});
			}
		}
	}
	if (tables.empty()) {
		return result;
	}
	// the exact types of every table, as DuckDB has them: one STRUCT of the row
	// per table
	std::string types_sql = "SELECT ";
	for (idx_t i = 0; i < tables.size(); i++) {
		types_sql += (i == 0 ? "" : ", ") + std::string("(SELECT __quack_row FROM ") +
		             tables[i].schema->RemoteEntryName(tables[i].name) + " AS __quack_row LIMIT 0) AS \"" +
		             std::to_string(i) + "\"";
	}
	auto types = connection->Query(context, types_sql + " LIMIT 0");
	// defaults and NOT NULL
	auto columns = connection->Query(context, "SELECT table_oid, column_name, column_default, is_nullable FROM "
	                                          "duckdb_columns() WHERE database_name NOT IN ('system', 'temp')");
	std::map<int64_t, std::map<std::string, std::pair<std::string, bool>>> column_info;
	for (auto &chunk : columns.chunks) {
		for (idx_t row = 0; row < chunk.GetRowCount(); row++) {
			auto nullable = chunk.GetVector(3).GetValue(row);
			column_info[chunk.GetVector(0).GetValue(row).Get<int64_t>()][Text(chunk, 1, row)] = {
			    Text(chunk, 2, row), !nullable.IsNull() && !nullable.Get<bool>()};
		}
	}
	// the constraints come from the CREATE TABLE: the server's
	// duckdb_constraints() binds every CHECK, and fails on one it cannot bind
	// outside the search path it was created with
	auto client = context.Connect();
	for (idx_t i = 0; i < tables.size(); i++) {
		auto &relation = tables[i];
		auto &schema = *relation.schema;
		auto &row_type = types.types[i];
		VirtualTableInfo info(relation.name);
		auto &info_by_column = column_info[relation.oid];
		for (idx_t c = 0; c < row_type.GetStructChildCount(); c++) {
			auto column_name = std::string(row_type.GetStructChildName(c));
			info.AddColumn(column_name, row_type.GetStructChildType(c));
			auto entry = info_by_column.find(column_name);
			if (entry == info_by_column.end()) {
				continue;
			}
			if (entry->second.second) {
				info.SetColumnNotNull(c);
			}
			if (!entry->second.first.empty()) {
				// the server evaluates the default: it may call what only the server
				// has
				info.SetColumnValue(c, VirtualTableInfo::ColumnValue::REMOTE_DEFAULT);
			}
		}
		// the server's rowid is not readable through a scan: a query asking for it
		// is pushed down whole, or fails
		info.SetRowId();
		info.SetScanFunction(*scan_function);
		try {
			auto constraints = ParseConstraints(client, relation.sql);
			for (auto &constraint : constraints) {
				info.AddConstraint(constraint);
			}
			BindChecks(client, factory, row_type, constraints);
			schema.AddTable(std::make_unique<QuackTable>(schema, info, *this, schema.RemoteEntryName(relation.name)));
		} catch (std::exception &ex) {
			auto display_name = schema.DisplayName() + "." + relation.name;
			throw BinderException("Failed to bind remote table " + display_name + " while attaching quack catalog \"" +
			                      name + "\": " + ex.what() +
			                      "\nQuack ATTACH requires all remote table "
			                      "definitions to bind on the client.\n"
			                      "For Iceberg tables listed with UNKNOWN column "
			                      "types, attach the Iceberg catalog "
			                      "on the server with TABLE_RESOLUTION "
			                      "'eager'.\nAlternatively, use quack_query() to "
			                      "run SQL on the server without ATTACH.\nSQL: " +
			                      relation.sql);
		}
	}
	return result;
}

std::unique_ptr<VirtualCatalogTransaction> QuackDatabase::BeginTransaction(BeginTransactionInput &) {
	return std::make_unique<QuackTransaction>(*this);
}

VirtualSchemaEntry *QuackDatabase::FindSchema(SchemaFindInput &input) {
	auto name = std::string(input.GetName());
	auto parent = input.GetParent();
	if (parent) {
		// the parent comes from the snapshot it was found in, which holds its
		// children
		return parent->Cast<QuackSchema>().FindChild(name);
	}
	auto &context = input.GetContext();
	auto current = GetSnapshot(context);
	Transaction(input).Retain(current);
	auto entry = current->by_name.find(Lower(name));
	return entry == current->by_name.end() ? nullptr : entry->second;
}

void QuackDatabase::ListSchemas(SchemaListInput &input) {
	auto current = GetSnapshot(input.GetContext());
	Transaction(input).Retain(current);
	for (auto &schema : current->schemas) {
		input.Add(*schema);
	}
}

VirtualSchemaEntry &QuackDatabase::CreateSchema(SchemaCreateInput &input) {
	auto &context = input.GetContext();
	// the local schema path is how the server names the schema, so the SQL
	// without the database name creates it
	Transaction(input).Query(context, std::string(input.GetSQL()));
	Invalidate();
	// the schema as the statement creating it sees it, below the parent it was
	// created in; lookups after it go to the snapshot loaded next
	auto holder = std::make_shared<CatalogSnapshot>();
	auto name = std::string(input.GetName());
	auto parent = input.GetParent();
	if (parent) {
		holder->schemas.push_back(std::make_unique<QuackSchema>(parent->Cast<QuackSchema>(), name));
	} else {
		holder->schemas.push_back(std::make_unique<QuackSchema>(*this, name));
	}
	auto &result = *holder->schemas.back();
	std::lock_guard<std::mutex> guard(lock);
	all_snapshots.push_back(std::move(holder));
	return result;
}

void QuackDatabase::DropSchema(VirtualSchemaEntry &schema, SchemaDropInput &input) {
	auto &context = input.GetContext();
	Transaction(input).Query(context, "DROP SCHEMA " + schema.Cast<QuackSchema>().RemoteSchemaName() +
	                                      (input.IsCascade() ? " CASCADE" : ""));
	Invalidate();
}

uint64_t QuackDatabase::GetDatabaseSize(DatabaseSizeInput &) {
	// the data lives on the server and takes no local space
	return 0;
}

void QuackDatabase::PushdownQuery(QueryPushdownInput &input) {
	auto &factory = input.GetContext().GetFactory();
	auto kind = input.GetKind();
	input.SetFunctionName("quack_query_by_name");
	input.AddArgument(Value::Create(factory, varchar_t(name)));
	input.AddArgument(Value::Create(factory, varchar_t(std::string(input.GetSQL()))));
	// CONNECT forwards the statements verbatim: a BEGIN among them must not land
	// in a transaction of ours
	input.AddNamedArgument("use_transaction", Value::Create(factory, kind != QueryPushdownInput::Kind::CONNECT));
	if (kind == QueryPushdownInput::Kind::STATEMENT) {
		// the statement changes the catalog of the server
		input.AddNamedArgument("refresh_catalog", Value::Create(factory, true));
	}
}

void ClearQuackCaches(Context &context) {
	auto connection = context.Connect();
	auto result = connection.Execute("SELECT database_name FROM duckdb_databases() WHERE type = 'quack'");
	std::vector<std::string> names;
	while (true) {
		auto chunk = result.FetchChunk();
		if (!chunk || chunk.GetRowCount() == 0) {
			break;
		}
		for (idx_t row = 0; row < chunk.GetRowCount(); row++) {
			names.push_back(Text(chunk, 0, row));
		}
	}
	for (auto &name : names) {
		auto database = VirtualCatalog::FindDatabase(context, QUACK_CATALOG_TYPE, name);
		if (database) {
			// reloads now, as the original does, so that the servers see a request
			auto &quack = database->Cast<QuackDatabase>();
			quack.Invalidate();
			quack.GetSnapshot(context);
		}
	}
}

void RegisterQuackCatalog(Extension &extension, Factory &factory, const std::shared_ptr<QuackState> &state) {
	auto catalog = VirtualCatalog::Create<QuackDatabase>(factory, QUACK_CATALOG_TYPE);
	catalog.SetUserData<QuackStateRef>(QuackStateRef {state});
	// the schemas mirror the server's schema tree
	catalog.SetNestedSchemas(true);
	// the operators that write to the server are named as the original names them
	catalog.SetOperatorPrefix("QUACK");
	extension.Register(catalog);
}

} // namespace quack
