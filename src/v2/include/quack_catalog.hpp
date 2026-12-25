//===----------------------------------------------------------------------===//
// The quack virtual catalog: a database attached from a Quack server
//===----------------------------------------------------------------------===//

#pragma once

#include "quack_client.hpp"
#include "quack_common.hpp"

namespace quack {

class QuackDatabase;
struct CatalogSnapshot;

//! The transaction of a DuckDB transaction on the server: begun on the first
//! statement that needs it
class QuackTransaction final : public duckdb::cxx::VirtualCatalogTransaction {
public:
	explicit QuackTransaction(QuackDatabase &database);
	void Commit(duckdb::cxx::Context &context) override;
	void Rollback(duckdb::cxx::Context &context) override;
	//! Begins the transaction on the server, unless it began already
	void ForceStart(duckdb::cxx::Context &context);
	//! Runs a statement in the transaction
	RemoteResult Query(duckdb::cxx::Context &context, const std::string &sql);
	//! Keeps a catalog snapshot alive while the transaction uses its entries
	void Retain(std::shared_ptr<CatalogSnapshot> snapshot);

private:
	QuackDatabase &database;
	//! The catalog version when the transaction began
	uint64_t start_version;
	bool started = false;
	bool finished = false;
	std::mutex lock;
	std::vector<std::shared_ptr<CatalogSnapshot>> snapshots;
};

class QuackDatabase final : public duckdb::cxx::VirtualDatabase {
public:
	explicit QuackDatabase(duckdb::cxx::VirtualCatalog::AttachInput &input);
	~QuackDatabase() override;

	std::unique_ptr<duckdb::cxx::VirtualCatalogTransaction> BeginTransaction(BeginTransactionInput &input) override;
	duckdb::cxx::VirtualSchemaEntry *FindSchema(SchemaFindInput &input) override;
	void ListSchemas(SchemaListInput &input) override;
	duckdb::cxx::VirtualSchemaEntry &CreateSchema(SchemaCreateInput &input) override;
	void DropSchema(duckdb::cxx::VirtualSchemaEntry &schema, SchemaDropInput &input) override;
	uint64_t GetDatabaseSize(DatabaseSizeInput &input) override;
	void PushdownQuery(QueryPushdownInput &input) override;

	const std::string &GetName() const {
		return name;
	}
	const std::shared_ptr<ClientConnection> &GetConnection() const {
		return connection;
	}
	//! The snapshot of the server's catalog, loaded again after it was
	//! invalidated
	std::shared_ptr<CatalogSnapshot> GetSnapshot(duckdb::cxx::Context &context);
	void Invalidate();
	//! Invalidates the snapshot if the catalog changed since `version`
	void InvalidateIfChangedSince(uint64_t version);
	uint64_t InvalidatedVersion();
	const duckdb::cxx::VirtualScanFunction &GetScanFunction() const {
		return *scan_function;
	}
	//! The quack database attached under `name`
	static QuackDatabase &Get(duckdb::cxx::Context &context, const std::string &name);
	static QuackTransaction &GetTransaction(duckdb::cxx::Context &context, QuackDatabase &database);

private:
	std::shared_ptr<CatalogSnapshot> Load(duckdb::cxx::Context &context);

	//! Whether this database instance runs a server, whose statements may look at
	//! this database while it loads
	bool ServesInProcess();

	std::string name;
	std::shared_ptr<QuackState> state;
	std::shared_ptr<ClientConnection> connection;
	std::unique_ptr<duckdb::cxx::VirtualScanFunction> scan_function;
	std::mutex lock;
	bool loading = false;
	//! Signalled when a load ends
	std::condition_variable load_done;
	uint64_t invalidated_version = 1;
	uint64_t loaded_version = 0;
	std::shared_ptr<CatalogSnapshot> snapshot;
	//! Every snapshot ever loaded: the engine may hold on to their entries beyond
	//! a transaction
	std::vector<std::shared_ptr<CatalogSnapshot>> all_snapshots;
};

//! The scan of an attached table
duckdb::cxx::TableFunction CreateRemoteTableScan(duckdb::cxx::Factory &factory);

//! What a scan of a remote query or table reads
struct RemoteScanBindData {
	std::shared_ptr<ClientConnection> connection;
	//! The query to run again when the PREPARE response of bind was consumed
	//! already
	std::string sql;
	//! For an attached table: the table as the server names it, and its column
	//! count
	std::string remote_table;
	idx_t column_count = 0;
	//! The PREPARE response of bind, taken by the first scan
	struct Prepared {
		std::mutex lock;
		std::vector<duckdb::cxx::DataChunk> chunks;
		bool consumed = false;
	};
	std::shared_ptr<Prepared> prepared = std::make_shared<Prepared>();
	bool needs_more_fetch = false;
	QueryUuid uuid;
};

//! The scan callbacks of a remote query or table
void RemoteScanInitGlobal(duckdb::cxx::TableFunction::InitGlobalInput &input);
void RemoteScanExec(duckdb::cxx::TableFunction::ExecInput &input);

} // namespace quack
