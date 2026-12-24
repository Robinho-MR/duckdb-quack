#include "quack_catalog.hpp"
#include "quack_common.hpp"
#include "quack_server.hpp"

#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cctype>
#include <chrono>
#include <cstdlib>
#include <deque>
#include <set>

namespace quack {

using namespace duckdb::cxx;

//===--------------------------------------------------------------------===//
// Helpers
//===--------------------------------------------------------------------===//
std::optional<Value> GetSetting(const Config &config, const char *name) {
	auto option = config.TryGetOption(name);
	if (!option || option->value.IsNull()) {
		return std::nullopt;
	}
	return std::move(option->value);
}

idx_t GetUBigintSetting(const Config &config, const char *name, idx_t default_value) {
	auto value = GetSetting(config, name);
	return value ? value->Get<uint64_t>() : default_value;
}

bool GetBoolSetting(const Config &config, const char *name, bool default_value) {
	auto value = GetSetting(config, name);
	return value ? value->Get<bool>() : default_value;
}

std::string GetStringSetting(const Config &config, const char *name, const std::string &default_value) {
	auto value = GetSetting(config, name);
	return value ? value->ToText() : default_value;
}

std::string HexEncode(const unsigned char *data, idx_t size) {
	static const char *HEX = "0123456789abcdef";
	std::string result;
	for (idx_t i = 0; i < size; i++) {
		result += HEX[data[i] >> 4];
		result += HEX[data[i] & 0x0F];
	}
	return result;
}

std::string RandomToken() {
	unsigned char bytes[16];
	if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
		throw IOException("Failed to generate a random token");
	}
	auto token = HexEncode(bytes, sizeof(bytes));
	for (auto &c : token) {
		c = static_cast<char>(toupper(c));
	}
	return token;
}

std::string HmacSha256Hex(const std::string &key, const std::string &message) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
	     reinterpret_cast<const unsigned char *>(message.data()), message.size(), digest, &length);
	return HexEncode(digest, length);
}

bool TimingSafeEqual(const std::string &a, const std::string &b) {
	if (a.size() != b.size()) {
		return false;
	}
	volatile unsigned char result = 0;
	for (size_t i = 0; i < a.size(); i++) {
		result |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
	}
	return result == 0;
}

std::optional<Secret> FindQuackSecret(Context &context, const std::optional<std::string> &name, const std::string &path,
                                      bool allow_single_secret) {
	if (name) {
		if (name->empty()) {
			throw InvalidInputException("secret cannot be empty");
		}
		auto secret = context.GetSecretByName(*name);
		if (!secret) {
			throw InvalidInputException("Secret with name \"" + *name + "\" not found");
		}
		if (secret->GetType() != QUACK_SECRET_TYPE) {
			throw InvalidInputException("Secret \"" + *name + "\" has type \"" + secret->GetType() +
			                            "\" - a secret of type \"quack\" is required");
		}
		return secret;
	}
	auto match = context.LookupSecret(path, QUACK_SECRET_TYPE);
	if (match || !allow_single_secret) {
		return match;
	}
	std::optional<Secret> result;
	for (auto &secret : context.ListSecrets()) {
		if (secret.GetType() != QUACK_SECRET_TYPE) {
			continue;
		}
		if (result) {
			return std::nullopt;
		}
		result.emplace(std::move(secret));
	}
	return result;
}

std::string GetSecretToken(const Secret &secret) {
	auto token = secret.GetValue("token");
	if (!token || token->IsNull()) {
		throw InvalidInputException("Quack secret \"" + secret.GetName() + "\" does not contain a token");
	}
	return token->ToText();
}

std::string GetSecretFingerprint(const Secret &secret) {
	auto fingerprint = secret.GetValue("ssl_fingerprint");
	if (!fingerprint || fingerprint->IsNull()) {
		return std::string();
	}
	return fingerprint->ToText();
}

std::optional<std::string> GetSecretEndpoint(const Secret &secret) {
	std::optional<QuackUri> endpoint;
	for (auto &scope : secret.GetScopes()) {
		auto trimmed = Trim(scope);
		if (trimmed.empty() || trimmed == "quack:" || trimmed == "quack://") {
			continue;
		}
		QuackUri scope_uri(trimmed, false);
		if (endpoint && scope_uri.CanonicalUri() != endpoint->CanonicalUri()) {
			throw InvalidInputException("Secret \"" + secret.GetName() + "\" is scoped to multiple endpoints (" +
			                            endpoint->Uri() + " and " + scope_uri.Uri() +
			                            ") - specify the URI explicitly to choose one");
		}
		endpoint = scope_uri;
	}
	if (!endpoint) {
		return std::nullopt;
	}
	return endpoint->Uri();
}

//! The value of a named argument, or none when it is NULL (the default of every
//! option)
static std::optional<Value> NamedArg(FunctionBindInput &input, const std::string &name) {
	auto index = input.FindArg(name);
	if (!index) {
		return std::nullopt;
	}
	auto value = input.TryGetConstantArgument(*index);
	if (!value || value->IsNull()) {
		return std::nullopt;
	}
	return value;
}

//! A typed kwarg as passed, NULL included; nullopt when the caller left it out
static std::optional<Value> PassedArg(FunctionBindInput &input, const std::string &name) {
	auto index = input.FindArg(name);
	if (!index) {
		return std::nullopt;
	}
	auto value = input.TryGetConstantArgument(*index);
	if (!value) {
		throw InvalidInputException(name + " must be a constant");
	}
	return value;
}

static std::string RequireString(FunctionBindInput &input, idx_t index, const char *error) {
	auto value = input.GetConstantArgument(index);
	if (value.IsNull()) {
		throw BinderException(error);
	}
	return value.ToText();
}

//! Column names as a table function must have them: unique
static std::vector<std::string> DeduplicateNames(const std::vector<std::string> &names) {
	std::vector<std::string> result;
	std::set<std::string> taken;
	for (auto &name : names) {
		auto candidate = name;
		for (idx_t suffix = 1; taken.count(Lower(candidate)); suffix++) {
			candidate = name + "_" + std::to_string(suffix);
		}
		taken.insert(Lower(candidate));
		result.push_back(candidate);
	}
	return result;
}

//===--------------------------------------------------------------------===//
// Remote scans
//===--------------------------------------------------------------------===//
struct RemoteScanGlobal {
	std::shared_ptr<ClientConnection> connection;
	std::deque<DataChunk> chunks;
	std::optional<DataChunk> current;
	bool more = false;
	QueryUuid uuid;
	uint64_t next_batch = 1;
	//! Whether to acknowledge the result once it was read, so that the server can
	//! drop its cache of it
	bool acknowledge = false;
	bool acknowledged = false;
	//! For a query: the result column each output vector reads, as the scan
	//! asked for them; empty when the server sends the columns already projected
	std::vector<idx_t> columns;
};

//! Tells the server the client has the whole result. Best effort: the query has
//! its rows already.
static void Acknowledge(Context &context, RemoteScanGlobal &global) {
	if (!global.acknowledge || global.acknowledged || global.uuid.IsZero()) {
		return;
	}
	global.acknowledged = true;
	try {
		Message ack(MessageType::ACKNOWLEDGEMENT);
		ack.query_uuid = global.uuid;
		global.connection->Request(std::move(ack), &context);
	} catch (std::exception &ex) {
		try {
			context.Log(LogLevel::LOG_WARNING, std::string("Quack: acknowledgement failed and was ignored "
			                                               "(query already completed): ") +
			                                       ex.what());
		} catch (...) {
		}
	}
}

static void PrepareInto(Context &context, ClientConnection &connection, const std::string &sql,
                        RemoteScanGlobal &global) {
	Message prepare(MessageType::PREPARE_REQUEST);
	prepare.sql_query = sql;
	prepare.query_uuid = QueryUuid::Random();
	auto response = connection.Request(std::move(prepare), &context);
	for (auto &chunk : response.received_chunks) {
		global.chunks.push_back(std::move(chunk));
	}
	global.more = response.needs_more_fetch;
	global.uuid = response.query_uuid;
}

void RemoteScanInitGlobal(TableFunction::InitGlobalInput &input) {
	auto &bind = input.GetBindData<RemoteScanBindData>();
	auto &context = input.GetContext();
	auto global = std::make_unique<RemoteScanGlobal>();
	global->connection = bind.connection;
	global->acknowledge = GetBoolSetting(context.GetConfig(), "quack_enable_reconnects", false);
	if (!bind.remote_table.empty()) {
		// an attached table: read only the columns the query needs
		std::string select;
		for (idx_t i = 0; i < input.GetColumnCount(); i++) {
			auto column = input.GetColumnIndex(i);
			select += i == 0 ? "" : ", ";
			if (TableFunction::IsVirtualColumn(column)) {
				if (TableFunction::GetVirtualColumn(column) == TableFunction::VirtualColumn::ROW_ID) {
					throw NotImplementedException("quack does not support rowid on remote tables");
				}
				select += "NULL::BOOLEAN";
			} else {
				select += "#" + std::to_string(column + 1);
			}
		}
		if (select.empty()) {
			select = "NULL::BOOLEAN";
		}
		PrepareInto(context, *bind.connection, "SELECT " + select + " FROM " + bind.remote_table, *global);
	} else {
		// a query returns every column: the scan projects the ones it was asked for
		for (idx_t i = 0; i < input.GetColumnCount(); i++) {
			auto column = input.GetColumnIndex(i);
			if (TableFunction::IsVirtualColumn(column) &&
			    TableFunction::GetVirtualColumn(column) == TableFunction::VirtualColumn::ROW_ID) {
				throw NotImplementedException("quack does not support rowid on remote tables");
			}
			global->columns.push_back(column);
		}
		auto &prepared = *bind.prepared;
		std::unique_lock<std::mutex> guard(prepared.lock);
		if (!prepared.consumed) {
			prepared.consumed = true;
			for (auto &chunk : prepared.chunks) {
				global->chunks.push_back(std::move(chunk));
			}
			prepared.chunks.clear();
			global->more = bind.needs_more_fetch;
			global->uuid = bind.uuid;
		} else {
			// a prepared statement runs again: so does its query
			guard.unlock();
			PrepareInto(context, *bind.connection, bind.sql, *global);
		}
	}
	input.SetGlobalState<RemoteScanGlobal>(std::move(*global));
}

void RemoteScanExec(TableFunction::ExecInput &input) {
	auto &global = input.GetGlobalState<RemoteScanGlobal>();
	auto &context = input.GetContext();
	while (global.chunks.empty() && global.more) {
		Message fetch(MessageType::FETCH_REQUEST);
		fetch.query_uuid = global.uuid;
		fetch.fetch_batch_index = global.next_batch;
		fetch.ack_index = global.next_batch - 1;
		auto response = global.connection->Request(std::move(fetch), &context);
		global.next_batch++;
		if (response.received_chunks.empty()) {
			global.more = false;
			break;
		}
		for (auto &chunk : response.received_chunks) {
			global.chunks.push_back(std::move(chunk));
		}
	}
	if (global.chunks.empty()) {
		global.current.reset();
		Acknowledge(context, global);
		return;
	}
	global.current = std::move(global.chunks.front());
	global.chunks.pop_front();
	if (global.chunks.empty() && !global.more) {
		// a LIMIT may not ask for more after the last chunk
		Acknowledge(context, global);
	}
	auto &chunk = *global.current;
	auto output = input.GetOutputChunk();
	if (global.columns.empty()) {
		auto count = std::min(output.GetVectorCount(), chunk.GetVectorCount());
		for (idx_t c = 0; c < count; c++) {
			auto vector = output.GetVector(c);
			vector.Reference(chunk.GetVector(c));
		}
		if (output.GetVectorCount() > 0) {
			output.GetVector(0).SetSize(chunk.GetRowCount());
		}
		return;
	}
	for (idx_t c = 0; c < output.GetVectorCount() && c < global.columns.size(); c++) {
		auto vector = output.GetVector(c);
		auto column = global.columns[c];
		if (TableFunction::IsVirtualColumn(column)) {
			// the empty column of count(*): its value is never read
			auto &factory = input.GetContext().GetFactory();
			vector.MakeConstant(Value::CreateNull(factory, vector.GetLogicalType()), chunk.GetRowCount());
		} else {
			vector.Reference(chunk.GetVector(column));
			vector.SetSize(chunk.GetRowCount());
		}
	}
}

TableFunction CreateRemoteTableScan(Factory &factory) {
	auto function = TableFunction::Create(factory);
	function.SetName("quack_query")
	    .SetProjectionPushdown(true)
	    .AddVirtualColumn(TableFunction::VirtualColumn::EMPTY)
	    .SetInitGlobalCallback(RemoteScanInitGlobal)
	    .SetExecCallback(RemoteScanExec);
	return function;
}

static void BindRemoteQuery(TableFunction::BindInput &input, std::shared_ptr<ClientConnection> connection,
                            const std::string &sql, QuackDatabase *database, bool refresh_catalog) {
	auto &context = input.GetContext();
	RemoteScanBindData bind;
	bind.connection = std::move(connection);
	bind.sql = sql;
	Message prepare(MessageType::PREPARE_REQUEST);
	prepare.sql_query = sql;
	prepare.query_uuid = QueryUuid::Random();
	auto response = bind.connection->Request(std::move(prepare), &context);
	if (refresh_catalog && database) {
		// the server ran the statement when it prepared it: the catalog may have
		// changed
		database->Invalidate();
	}
	auto types = DecodeTypes(response);
	auto names = DeduplicateNames(response.result_names);
	for (idx_t i = 0; i < types.size(); i++) {
		input.AddResultColumn(names[i], types[i]);
	}
	bind.prepared->chunks = std::move(response.received_chunks);
	bind.needs_more_fetch = response.needs_more_fetch;
	bind.uuid = response.query_uuid;
	input.SetBindData<RemoteScanBindData>(std::move(bind));
}

static void QuackQueryBind(TableFunction::BindInput &input) {
	auto uri_text = RequireString(input, 0, "quack_query URI and query parameters cannot be NULL");
	auto sql = RequireString(input, 1, "quack_query URI and query parameters cannot be NULL");
	auto &context = input.GetContext();
	QuackUri initial(uri_text);
	auto enable_ssl = !initial.IsLocal();
	auto disable_ssl = NamedArg(input, "disable_ssl");
	if (disable_ssl) {
		enable_ssl = !disable_ssl->Get<bool>();
	}
	auto fingerprint = NamedArg(input, "ssl_fingerprint");
	if (fingerprint) {
		if (!enable_ssl && disable_ssl) {
			throw InvalidInputException("ssl_fingerprint pins the server's TLS "
			                            "certificate and cannot be combined "
			                            "with disable_ssl");
		}
		enable_ssl = true;
	}
	QuackUri uri(initial.Uri(), enable_ssl);
	if (fingerprint) {
		uri.SetSslFingerprint(fingerprint->ToText());
	}
	auto token = NamedArg(input, "token");
	auto client_id = ClientConnection::ResolveClientId(context, PassedArg(input, "client_id"));
	auto heartbeat = ClientConnection::ResolveHeartbeatTimeout(context, PassedArg(input, "heartbeat_timeout"));
	auto connection =
	    ClientConnection::Connect(context, uri, token ? token->ToText() : std::string(), client_id, heartbeat);
	BindRemoteQuery(input, std::move(connection), sql, nullptr, false);
}

static void QuackQueryByNameBind(TableFunction::BindInput &input) {
	auto name = RequireString(input, 0, "catalog_name and query parameters cannot be NULL");
	auto sql = RequireString(input, 1, "catalog_name and query parameters cannot be NULL");
	auto &context = input.GetContext();
	auto use_transaction = input.GetConstantArgument(*input.FindArg("use_transaction"));
	auto refresh_catalog = input.GetConstantArgument(*input.FindArg("refresh_catalog"));
	if (use_transaction.IsNull()) {
		throw InvalidInputException("use_transaction cannot be null");
	}
	if (refresh_catalog.IsNull()) {
		throw InvalidInputException("refresh_catalog cannot be null");
	}
	auto &database = QuackDatabase::Get(context, name);
	if (use_transaction.Get<bool>()) {
		QuackDatabase::GetTransaction(context, database).ForceStart(context);
	}
	BindRemoteQuery(input, database.GetConnection(), sql, &database, refresh_catalog.Get<bool>());
}

//===--------------------------------------------------------------------===//
// scan_data_from_quack_client
//===--------------------------------------------------------------------===//
struct ClientScanBindData {
	std::shared_ptr<ClientDataStream> stream;
	bool ordered = true;
};

struct ClientScanGlobal {
	std::optional<std::vector<DataChunk>> batch;
	idx_t position = 0;
};

static void ClientScanBind(TableFunction::BindInput &input) {
	auto session = Server::CurrentSession();
	if (!session) {
		throw InvalidInputException("scan_data_from_quack_client is an internal "
		                            "function driven by the quack server");
	}
	auto stream_id = RequireString(input, 0, "scan_data_from_quack_client stream id cannot be NULL");
	auto prototype = input.GetArgType(1);
	if (prototype.GetTypeId() != LogicalTypeId::STRUCT) {
		throw InvalidInputException("scan_data_from_quack_client: the second argument must be a STRUCT "
		                            "prototype, for example "
		                            "NULL::STRUCT(a INTEGER)");
	}
	for (idx_t i = 0; i < prototype.GetStructChildCount(); i++) {
		input.AddResultColumn(std::string(prototype.GetStructChildName(i)), prototype.GetStructChildType(i));
	}
	auto ordered = NamedArg(input, "ordered");
	ClientScanBindData bind;
	bind.ordered = !ordered || ordered->Get<bool>();
	auto budget = GetUBigintSetting(session->connection.GetConfig(), "quack_server_stream_buffer_bytes",
	                                QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT);
	bind.stream = std::make_shared<ClientDataStream>(budget);
	{
		std::lock_guard<std::mutex> guard(session->lock);
		session->client_streams[stream_id] = bind.stream;
	}
	input.SetBindData<ClientScanBindData>(std::move(bind));
}

static void ClientScanInitGlobal(TableFunction::InitGlobalInput &input) {
	input.SetGlobalState<ClientScanGlobal>();
}

static void ClientScanExec(TableFunction::ExecInput &input) {
	auto &bind = input.GetBindData<ClientScanBindData>();
	auto &global = input.GetGlobalState<ClientScanGlobal>();
	auto &stream = *bind.stream;
	while (!global.batch || global.position >= global.batch->size()) {
		std::unique_lock<std::mutex> guard(stream.lock);
		while (true) {
			if (!stream.error.empty()) {
				throw InvalidInputException(stream.error);
			}
			auto entry = bind.ordered ? stream.batches.find(stream.next_index) : stream.batches.begin();
			if (entry != stream.batches.end()) {
				global.batch = std::move(entry->second);
				global.position = 0;
				stream.buffered_bytes -= stream.batch_bytes[entry->first];
				stream.batch_bytes.erase(entry->first);
				stream.batches.erase(entry);
				stream.next_index++;
				break;
			}
			if (stream.total_batches && stream.next_index > *stream.total_batches) {
				return;
			}
			stream.cv.wait_for(guard, std::chrono::milliseconds(100));
			guard.unlock();
			input.GetContext().InterruptCheck();
			guard.lock();
		}
		guard.unlock();
		stream.cv.notify_all();
	}
	auto &chunk = (*global.batch)[global.position++];
	auto output = input.GetOutputChunk();
	for (idx_t c = 0; c < output.GetVectorCount() && c < chunk.GetVectorCount(); c++) {
		auto vector = output.GetVector(c);
		vector.Reference(chunk.GetVector(c));
	}
	if (output.GetVectorCount() > 0) {
		output.GetVector(0).SetSize(chunk.GetRowCount());
	}
}

//===--------------------------------------------------------------------===//
// Servers
//===--------------------------------------------------------------------===//
struct ServeBindData {
	QuackUri uri;
	std::string token;
	std::string cert_file;
	std::string key_file;
	bool create_secret = false;
};

struct OnceState {
	bool done = false;
};

static void OnceInit(TableFunction::InitGlobalInput &input) {
	input.SetGlobalState<OnceState>();
}

static bool ClaimOnce(TableFunction::ExecInput &input) {
	auto &state = input.GetGlobalState<OnceState>();
	if (state.done) {
		return false;
	}
	state.done = true;
	return true;
}

static void SizeOutput(DataChunk &output, idx_t rows) {
	for (idx_t c = 0; c < output.GetVectorCount(); c++) {
		output.GetVector(c).SetSize(rows);
	}
}

//! The default of quack_serve's listen_uri: an omitted argument listens on
//! quack:localhost, a NULL one is an error
static constexpr const char *SERVE_DEFAULT_URI_SENTINEL = "\x01quack_serve default";

static void ServeBind(TableFunction::BindInput &input) {
	auto &context = input.GetContext();
	auto uri_arg = input.GetConstantArgument(0);
	if (uri_arg.IsNull()) {
		throw InvalidInputException("Invalid listen string specified");
	}
	std::string listen_uri = uri_arg.ToText();
	bool explicit_uri = listen_uri != SERVE_DEFAULT_URI_SENTINEL;
	if (!explicit_uri) {
		listen_uri = "quack:localhost";
	} else if (listen_uri.empty()) {
		throw InvalidInputException("Invalid listen string specified");
	}
	auto allow_other = NamedArg(input, "allow_other_hostname");
	auto token = NamedArg(input, "token");
	auto secret_name = PassedArg(input, "secret");
	if (secret_name && secret_name->IsNull()) {
		throw InvalidInputException("secret cannot be NULL");
	}
	if (token && secret_name) {
		throw InvalidInputException("Cannot specify both token and secret - the secret supplies the token");
	}
	auto lookup = explicit_uri ? QuackUri(listen_uri).CanonicalUri() : listen_uri;
	auto secret = FindQuackSecret(
	    context, secret_name ? std::optional<std::string>(secret_name->ToText()) : std::nullopt, lookup, !explicit_uri);
	ServeBindData bind;
	auto create_secret = NamedArg(input, "create_secret_if_not_exists");
	bind.create_secret = create_secret && create_secret->Get<bool>() && !secret_name && !secret;
	if (secret && !explicit_uri) {
		auto endpoint = GetSecretEndpoint(*secret);
		if (endpoint) {
			listen_uri = *endpoint;
		}
	}
	QuackUri initial(listen_uri);
	auto enable_ssl = !initial.IsLocal();
	auto disable_ssl = NamedArg(input, "disable_ssl");
	if (disable_ssl) {
		enable_ssl = !disable_ssl->Get<bool>();
	}
	bind.uri = QuackUri(listen_uri, enable_ssl);
	if (!(allow_other && allow_other->Get<bool>()) && !bind.uri.IsLocal()) {
		throw InvalidInputException("Only localhost is allowed as a Quack RPC hostname by default, set "
		                            "allow_other_hostname=true to override. "
		                            "We strongly recommend reverse-proxying the Quack RPC when making it "
		                            "publicly available.");
	}
	auto cert = NamedArg(input, "ssl_cert_file");
	auto key = NamedArg(input, "ssl_key_file");
	if (cert.has_value() != key.has_value()) {
		throw InvalidInputException("ssl_cert_file and ssl_key_file must be specified together");
	}
	if (cert) {
		if (!enable_ssl) {
			throw InvalidInputException("ssl_cert_file and ssl_key_file only apply when serving over HTTPS");
		}
		bind.cert_file = cert->ToText();
		bind.key_file = key->ToText();
		for (auto &file : {bind.cert_file, bind.key_file}) {
			if (file.empty() || !tls::FileExists(file)) {
				throw InvalidInputException("TLS file \"" + file + "\" does not exist");
			}
		}
	} else if (enable_ssl) {
		// the default pair, generated when missing
		auto directory = tls::DefaultCertificateDirectory(GetStringSetting(context.GetConfig(), "home_directory", ""));
		bind.cert_file = tls::CertificateFile(directory);
		bind.key_file = tls::PrivateKeyFile(directory);
	}
	if (token) {
		bind.token = token->ToText();
	} else if (secret) {
		bind.token = GetSecretToken(*secret);
	} else {
		bind.token = RandomToken();
	}
	if (bind.token.size() < 4) {
		throw InvalidInputException("Quack server token must be at least 4 characters long");
	}
	auto varchar = context.GetFactory().ParseType("VARCHAR");
	input.AddResultColumn("listen_uri", varchar);
	input.AddResultColumn("listen_url", varchar);
	input.AddResultColumn("auth_token", varchar);
	input.SetBindData<ServeBindData>(std::move(bind));
}

static void ServeExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto &bind = input.GetBindData<ServeBindData>();
	auto &state = *input.GetUserData<QuackStateRef>().state;
	auto &context = input.GetContext();
	auto server = std::make_shared<Server>(context, bind.uri, bind.token, bind.cert_file, bind.key_file,
	                                       input.GetUserData<QuackStateRef>().state);
	{
		std::lock_guard<std::mutex> guard(state.lock);
		for (auto &existing : state.servers) {
			if (existing->ListenUri().CanonicalUri() == server->ListenUri().CanonicalUri()) {
				throw InvalidInputException("Server already exists for " + server->ListenUri().CanonicalUri());
			}
		}
		state.servers.push_back(server);
	}
	if (bind.create_secret) {
		auto secret = Secret::Create(context.GetFactory());
		secret.SetType(QUACK_SECRET_TYPE)
		    .SetName("__default_quack")
		    .SetProvider("config")
		    .SetPersistType("PERSISTENT")
		    .AddScope("quack:")
		    .SetValue("token", Value::Create(context.GetFactory(), varchar_t(bind.token)))
		    .AddRedactedKey("token");
		context.CreateSecret(secret, SecretOnConflict::KEEP);
	}
	auto output = input.GetOutputChunk();
	auto &uri = server->ListenUri();
	output.GetVector(0).AssignString(0, uri.Uri());
	output.GetVector(1).AssignString(0, uri.Http());
	output.GetVector(2).AssignString(0, bind.token);
	output.GetVector(0).SetSize(1);
}

struct StopBindData {
	QuackUri uri;
};

static void ClearCacheBind(TableFunction::BindInput &input) {
	ClearQuackCaches(input.GetContext());
	input.AddResultColumn("Success", input.GetContext().GetFactory().ParseType("BOOLEAN"));
}

static void NoRowsExec(TableFunction::ExecInput &) {
}

static void StopBind(TableFunction::BindInput &input) {
	auto uri = RequireString(input, 0, "Invalid listen string specified");
	if (uri.empty()) {
		throw InvalidInputException("Invalid listen string specified");
	}
	input.AddResultColumn("status", input.GetContext().GetFactory().ParseType("VARCHAR"));
	input.SetBindData<StopBindData>(StopBindData {QuackUri(uri, true)});
}

static void StopExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto &bind = input.GetBindData<StopBindData>();
	auto &state = *input.GetUserData<QuackStateRef>().state;
	std::shared_ptr<Server> server;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		for (auto it = state.servers.begin(); it != state.servers.end(); ++it) {
			if ((*it)->ListenUri().CanonicalUri() == bind.uri.CanonicalUri()) {
				server = *it;
				state.servers.erase(it);
				break;
			}
		}
	}
	auto output = input.GetOutputChunk();
	if (server) {
		server->StopAccepting();
		// the server may be stopped from one of its own requests, whose response
		// its teardown waits for: destroy it off this thread, which must not keep a
		// reference
		std::thread([doomed = std::move(server)]() mutable { doomed.reset(); }).detach();
		output.GetVector(0).AssignString(0, "Stopped listening on " + bind.uri.Uri());
	} else {
		output.GetVector(0).AssignString(0, "No server found listening on " + bind.uri.Uri());
	}
	output.GetVector(0).SetSize(1);
}

static void ServerListBind(TableFunction::BindInput &input) {
	auto &factory = input.GetContext().GetFactory();
	input.AddResultColumn("listen_uri", factory.ParseType("VARCHAR"));
	input.AddResultColumn("listen_url", factory.ParseType("VARCHAR"));
	input.AddResultColumn("host", factory.ParseType("VARCHAR"));
	input.AddResultColumn("port", factory.ParseType("USMALLINT"));
	input.AddResultColumn("active_connections", factory.ParseType("UBIGINT"));
	input.AddResultColumn("info", factory.ParseType("MAP(VARCHAR, VARCHAR)"));
}

static void ServerListExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto &state = *input.GetUserData<QuackStateRef>().state;
	auto &factory = input.GetContext().GetFactory();
	std::vector<std::shared_ptr<Server>> servers;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		servers = state.servers;
	}
	auto output = input.GetOutputChunk();
	SizeOutput(output, servers.size());
	idx_t row = 0;
	for (auto &server : servers) {
		auto &uri = server->ListenUri();
		output.GetVector(0).AssignString(row, uri.Uri());
		output.GetVector(1).AssignString(row, uri.Http());
		output.GetVector(2).AssignString(row, uri.Host());
		output.GetVector(3).SetValue(row, Value::Create(factory, static_cast<uint16_t>(uri.Port())));
		output.GetVector(4).SetValue(row,
		                             Value::Create(factory, static_cast<uint64_t>(server->ActiveConnectionCount())));
		std::vector<std::pair<Value, Value>> info;
		auto add = [&](const char *key, const std::string &value) {
			info.emplace_back(Value::Create(factory, varchar_t(key)), Value::Create(factory, varchar_t(value)));
		};
		add("ipv6", uri.IPv6() ? "true" : "false");
		add("ssl", uri.Ssl() ? "true" : "false");
		if (uri.Ssl()) {
			add("ssl_fingerprint", server->SslFingerprint());
		}
		output.GetVector(5).SetValue(row, Value::CreateMap(factory, info));
		row++;
	}
	output.GetVector(0).SetSize(row);
}

struct GenerateKeysBindData {
	std::string directory;
};

static void GenerateKeysBind(TableFunction::BindInput &input) {
	GenerateKeysBindData bind;
	auto directory = NamedArg(input, "directory");
	if (directory) {
		bind.directory = directory->ToText();
		if (bind.directory.empty()) {
			throw InvalidInputException("Invalid certificate directory specified");
		}
	} else {
		bind.directory =
		    tls::DefaultCertificateDirectory(GetStringSetting(input.GetContext().GetConfig(), "home_directory", ""));
	}
	auto varchar = input.GetContext().GetFactory().ParseType("VARCHAR");
	for (auto name : {"cert_file", "key_file", "fingerprint", "status"}) {
		input.AddResultColumn(name, varchar);
	}
	input.SetBindData<GenerateKeysBindData>(std::move(bind));
}

static void GenerateKeysExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto directory = input.GetBindData<GenerateKeysBindData>().directory;
	if (directory.empty()) {
		directory = tls::DefaultCertificateDirectory();
	} else {
		tls::CreateDirectories(directory);
	}
	auto cert_file = tls::CertificateFile(directory);
	auto key_file = tls::PrivateKeyFile(directory);
	auto output = input.GetOutputChunk();
	SizeOutput(output, 1);
	output.GetVector(0).AssignString(0, cert_file);
	output.GetVector(1).AssignString(0, key_file);
	if (tls::FileExists(cert_file) || tls::FileExists(key_file)) {
		if (tls::FileExists(cert_file)) {
			output.GetVector(2).AssignString(0, tls::CertificateFingerprint(cert_file));
		} else {
			output.GetVector(2).SetNull(0);
		}
		output.GetVector(3).AssignString(0, "Key file(s) exist in " + directory + " - remove to recreate them");
	} else {
		tls::GenerateKeys(cert_file, key_file);
		output.GetVector(2).AssignString(0, tls::CertificateFingerprint(cert_file));
		output.GetVector(3).AssignString(0, "Key files generated in " + directory);
	}
	output.GetVector(0).SetSize(1);
}

static const char *QueryStateName(QueryState state) {
	switch (state) {
	case QueryState::IDLE:
		return "idle";
	case QueryState::ACTIVE:
		return "active";
	case QueryState::FINISHED:
		return "finished";
	case QueryState::CANCELLED:
		return "cancelled";
	default:
		return "unknown";
	}
}

static void ActiveConnectionsBind(TableFunction::BindInput &input) {
	auto &factory = input.GetContext().GetFactory();
	auto varchar = factory.ParseType("VARCHAR");
	input.AddResultColumn("server_id", varchar);
	input.AddResultColumn("connection_id", varchar);
	input.AddResultColumn("query", varchar);
	input.AddResultColumn("state", varchar);
	input.AddResultColumn("client_id_hash", varchar);
	input.AddResultColumn("cached_rows", factory.ParseType("BIGINT"));
	input.AddResultColumn("query_started_at", factory.ParseType("TIMESTAMP"));
}

static void ActiveConnectionsExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto &state = *input.GetUserData<QuackStateRef>().state;
	auto &factory = input.GetContext().GetFactory();
	std::vector<std::shared_ptr<Server>> servers;
	{
		std::lock_guard<std::mutex> guard(state.lock);
		servers = state.servers;
	}
	std::vector<std::pair<std::string, ConnectionSnapshot>> rows;
	for (auto &server : servers) {
		for (auto &snapshot : server->Snapshot()) {
			rows.emplace_back(server->ListenUri().CanonicalUri(), std::move(snapshot));
		}
	}
	auto output = input.GetOutputChunk();
	if (rows.size() > output.GetCapacity()) {
		rows.resize(output.GetCapacity());
	}
	SizeOutput(output, rows.size());
	idx_t row = 0;
	for (auto &entry : rows) {
		auto &snapshot = entry.second;
		{
			output.GetVector(0).AssignString(row, entry.first);
			output.GetVector(1).AssignString(row, snapshot.connection_id);
			output.GetVector(2).AssignString(row, snapshot.sql_query);
			output.GetVector(3).AssignString(row, QueryStateName(snapshot.query_state));
			if (snapshot.client_id_hash.empty()) {
				output.GetVector(4).SetNull(row);
			} else {
				output.GetVector(4).AssignString(row, snapshot.client_id_hash);
			}
			if (snapshot.cached_rows) {
				output.GetVector(5).SetValue(row, Value::Create(factory, int64_t(*snapshot.cached_rows)));
			} else {
				output.GetVector(5).SetNull(row);
			}
			if (snapshot.query_state == QueryState::IDLE) {
				output.GetVector(6).SetNull(row);
			} else {
				output.GetVector(6).SetValue(row, Value::Create(factory, timestamp_t {snapshot.query_started_at_us}));
			}
			row++;
		}
	}
	output.GetVector(0).SetSize(row);
}

struct CancelBindData {
	std::string connection_id;
};

static void CancelBind(TableFunction::BindInput &input) {
	auto name = RequireString(input, 0, "quack_cancel arguments cannot be NULL");
	auto target = RequireString(input, 1, "quack_cancel arguments cannot be NULL");
	auto &context = input.GetContext();
	auto &database = QuackDatabase::Get(context, name);
	Message cancel(MessageType::CANCEL_REQUEST, target);
	database.GetConnection()->Request(std::move(cancel), &context);
	auto &factory = context.GetFactory();
	input.AddResultColumn("connection_id", factory.ParseType("VARCHAR"));
	input.AddResultColumn("cancelled", factory.ParseType("BOOLEAN"));
	input.SetBindData<CancelBindData>(CancelBindData {target});
}

static void CancelExec(TableFunction::ExecInput &input) {
	if (!ClaimOnce(input)) {
		return;
	}
	auto output = input.GetOutputChunk();
	SizeOutput(output, 1);
	output.GetVector(0).AssignString(0, input.GetBindData<CancelBindData>().connection_id);
	output.GetVector(1).SetValue(0, Value::Create(input.GetContext().GetFactory(), true));
	output.GetVector(0).SetSize(1);
}

static void IdentifyBind(TableFunction::BindInput &input) {
	auto &context = input.GetContext();
	for (auto name : {"name", "provider", "hostname", "region", "meta"}) {
		auto value = NamedArg(input, name);
		if (value) {
			context.GetConfig().SetOption(std::string("whoami_") + name, *value, SettingScope::GLOBAL);
		}
	}
	input.AddResultColumn("ok", context.GetFactory().ParseType("BOOLEAN"));
}

static void NothingExec(TableFunction::ExecInput &) {
}

//===--------------------------------------------------------------------===//
// Scalar functions
//===--------------------------------------------------------------------===//
static void CheckTokenExec(ScalarFunction::ExecInput &input) {
	auto client = input.GetArg(1);
	auto server = input.GetArg(2);
	auto result = input.GetResult();
	result.SetSize(input.GetRowCount());
	auto &factory = input.GetContext().GetFactory();
	for (idx_t row = 0; row < input.GetRowCount(); row++) {
		auto a = client.GetValue(row);
		auto b = server.GetValue(row);
		bool ok = !a.IsNull() && !b.IsNull() && TimingSafeEqual(a.ToText(), b.ToText());
		result.SetValue(row, Value::Create(factory, ok));
	}
}

static void NopAuthorizationExec(ScalarFunction::ExecInput &input) {
	auto query = input.GetArg(1);
	auto result = input.GetResult();
	result.SetSize(input.GetRowCount());
	for (idx_t row = 0; row < input.GetRowCount(); row++) {
		result.SetValue(row, query.GetValue(row));
	}
}

static void ConnectionIdExec(ScalarFunction::ExecInput &input) {
	auto names = input.GetArg(0);
	auto result = input.GetResult();
	result.SetSize(input.GetRowCount());
	auto &context = input.GetContext();
	for (idx_t row = 0; row < input.GetRowCount(); row++) {
		auto name = names.GetValue(row);
		if (name.IsNull()) {
			throw BinderException("Catalog cannot be NULL");
		}
		auto &database = QuackDatabase::Get(context, name.ToText());
		result.AssignString(row, database.GetConnection()->ConnectionId());
	}
}

static void UriParserExec(ScalarFunction::ExecInput &input) {
	auto uris = input.GetArg(0);
	auto ssl = input.GetArg(1);
	auto result = input.GetResult();
	result.SetSize(input.GetRowCount());
	auto &factory = input.GetContext().GetFactory();
	for (idx_t row = 0; row < input.GetRowCount(); row++) {
		QuackUri parsed(uris.GetValue(row).ToText(), ssl.GetValue(row).Get<bool>());
		std::vector<std::pair<std::string, Value>> fields;
		fields.emplace_back("host", Value::Create(factory, varchar_t(parsed.Host())));
		fields.emplace_back("port", Value::Create(factory, parsed.Port()));
		fields.emplace_back("ipv6", Value::Create(factory, parsed.IPv6()));
		fields.emplace_back("ssl", Value::Create(factory, parsed.Ssl()));
		fields.emplace_back("url", Value::Create(factory, varchar_t(parsed.Http())));
		result.SetValue(row, Value::CreateStruct(factory, fields));
	}
}

//===--------------------------------------------------------------------===//
// The secret type
//===--------------------------------------------------------------------===//
static void CreateQuackSecret(SecretFunction::CreateInput &input) {
	auto &statement = input.GetInput();
	auto &output = input.GetOutput();
	for (auto &key : statement.GetKeys()) {
		auto value = statement.GetValue(key);
		if (!value) {
			continue;
		}
		auto lower = Lower(key);
		if (lower == "ssl_fingerprint") {
			output.SetValue(lower, Value::Create(input.GetContext().GetFactory(),
			                                     varchar_t(QuackUri::NormalizeFingerprint(value->ToText()))));
		} else if (lower == "token" || lower == "extra_http_headers") {
			output.SetValue(lower, *value);
		} else {
			throw InvalidInputException("Unknown named parameter for quack secret: " + lower);
		}
	}
	if (output.GetScopes().empty()) {
		output.AddScope("quack:");
	}
	output.AddRedactedKey("token");
}

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//
static void AddOption(Extension &extension, Factory &factory, const char *name, const char *type, const Value &value,
                      const char *description, bool global = false) {
	auto option = CustomOption::Create(factory);
	option.SetName(name).SetType(factory.ParseType(type)).SetDefaultValue(value).SetDescription(description);
	if (global) {
		option.SetDefaultScope(SettingScope::GLOBAL);
	}
	extension.Register(option);
}

static void ValidateHeartbeatSetting(CustomOption::UpdateInput &input) {
	if (input.IsReset()) {
		return;
	}
	auto value = input.GetValue();
	if (value.IsNull()) {
		throw InvalidInputException("heartbeat_timeout cannot be null");
	}
	ClientConnection::ValidateHeartbeatTimeout(value.Get<uint64_t>());
}

static constexpr const char *WHOAMI_SQL = R"SQL(SELECT
    NULLIF(current_setting('whoami_name'), '')::VARCHAR     AS name,
    NULLIF(current_setting('whoami_provider'), '')::VARCHAR AS provider,
    NULLIF(current_setting('whoami_hostname'), '')::VARCHAR AS hostname,
    NULLIF(current_setting('whoami_region'), '')::VARCHAR   AS region,
    to_microseconds(epoch_us(current_timestamp) - COALESCE(
      epoch_us(NULLIF(current_setting('whoami_started_at'), '')::TIMESTAMPTZ),
      current_setting('quack_loaded_at_us')::BIGINT
    ))                                                      AS uptime,
    current_timestamp                           AS ts_now,
    json_merge_patch(
      json_object(
        'duckdb_version', version(),
        'platform',       (SELECT platform FROM pragma_platform())
      ),
      COALESCE(TRY_CAST(current_setting('whoami_meta') AS JSON), '{}'::JSON)
    )                                           AS meta)SQL";

void RegisterQuackFunctions(Extension &extension, Factory &factory, const std::shared_ptr<QuackState> &state) {
	auto varchar = factory.ParseType("VARCHAR");
	auto boolean = factory.ParseType("BOOLEAN");
	auto ubigint = factory.ParseType("UBIGINT");
	auto any = factory.CreateType(LogicalTypeId::ANY);
	auto null_varchar = Value::CreateNull(factory, varchar);
	auto null_boolean = Value::CreateNull(factory, boolean);
	auto named = FunctionParameterKind::NAMED_ONLY;

	auto query = TableFunction::Create(factory);
	query.SetName("quack_query")
	    .SetProjectionPushdown(true)
	    .AddVirtualColumn(TableFunction::VirtualColumn::EMPTY)
	    .SetBindCallback(QuackQueryBind)
	    .SetInitGlobalCallback(RemoteScanInitGlobal)
	    .SetExecCallback(RemoteScanExec);
	query.GetSignature()
	    .AddParameter("uri", varchar)
	    .AddParameter("query", varchar)
	    .AddParameter("token", varchar, null_varchar, named)
	    .AddParameter("disable_ssl", boolean, null_boolean, named)
	    .AddParameter("ssl_fingerprint", varchar, null_varchar, named)
	    .AddTypedKwarg("options", "client_id", varchar)
	    .AddTypedKwarg("options", "heartbeat_timeout", ubigint);
	extension.Register(query);

	auto by_name = TableFunction::Create(factory);
	by_name.SetName("quack_query_by_name")
	    .SetProjectionPushdown(true)
	    .AddVirtualColumn(TableFunction::VirtualColumn::EMPTY)
	    .SetBindCallback(QuackQueryByNameBind)
	    .SetInitGlobalCallback(RemoteScanInitGlobal)
	    .SetExecCallback(RemoteScanExec);
	by_name.GetSignature()
	    .AddParameter("catalog_name", varchar)
	    .AddParameter("query", varchar)
	    .AddParameter("use_transaction", boolean, Value::Create(factory, false), named)
	    .AddParameter("refresh_catalog", boolean, Value::Create(factory, false), named);
	extension.Register(by_name);

	auto client_scan = TableFunction::Create(factory);
	client_scan.SetName("scan_data_from_quack_client")
	    .SetBindCallback(ClientScanBind)
	    .SetInitGlobalCallback(ClientScanInitGlobal)
	    .SetExecCallback(ClientScanExec);
	client_scan.GetSignature()
	    .AddParameter("stream_id", varchar)
	    .AddParameter("prototype", any)
	    .AddParameter("ordered", boolean, null_boolean, named);
	extension.Register(client_scan);

	auto serve = TableFunction::Create(factory);
	serve.SetName("quack_serve").SetBindCallback(ServeBind).SetInitGlobalCallback(OnceInit).SetExecCallback(ServeExec);
	serve.SetUserData<QuackStateRef>(QuackStateRef {state});
	serve.GetSignature()
	    .AddParameter("listen_uri", varchar, Value::Create(factory, varchar_t(SERVE_DEFAULT_URI_SENTINEL)),
	                  FunctionParameterKind::STANDARD)
	    .AddParameter("disable_ssl", boolean, null_boolean, named)
	    .AddParameter("ssl_cert_file", varchar, null_varchar, named)
	    .AddParameter("ssl_key_file", varchar, null_varchar, named)
	    .AddParameter("allow_other_hostname", boolean, null_boolean, named)
	    .AddParameter("token", varchar, null_varchar, named)
	    .AddParameter("create_secret_if_not_exists", boolean, null_boolean, named)
	    .AddTypedKwarg("options", "secret", varchar);
	extension.Register(serve);

	auto clear_cache = TableFunction::Create(factory);
	clear_cache.SetName("quack_clear_cache")
	    .SetBindCallback(ClearCacheBind)
	    .SetInitGlobalCallback(OnceInit)
	    .SetExecCallback(NoRowsExec);
	extension.Register(clear_cache);

	auto stop = TableFunction::Create(factory);
	stop.SetName("quack_stop").SetBindCallback(StopBind).SetInitGlobalCallback(OnceInit).SetExecCallback(StopExec);
	stop.SetUserData<QuackStateRef>(QuackStateRef {state});
	stop.GetSignature().AddParameter("listen_uri", varchar);
	extension.Register(stop);

	auto list = TableFunction::Create(factory);
	list.SetName("quack_server_list")
	    .SetBindCallback(ServerListBind)
	    .SetInitGlobalCallback(OnceInit)
	    .SetExecCallback(ServerListExec);
	list.SetUserData<QuackStateRef>(QuackStateRef {state});
	extension.Register(list);

	auto keys = TableFunction::Create(factory);
	keys.SetName("quack_generate_keys")
	    .SetBindCallback(GenerateKeysBind)
	    .SetInitGlobalCallback(OnceInit)
	    .SetExecCallback(GenerateKeysExec);
	keys.GetSignature().AddParameter("directory", varchar, null_varchar, named);
	extension.Register(keys);

	auto active = TableFunction::Create(factory);
	active.SetName("quack_active_connections")
	    .SetBindCallback(ActiveConnectionsBind)
	    .SetInitGlobalCallback(OnceInit)
	    .SetExecCallback(ActiveConnectionsExec);
	active.SetUserData<QuackStateRef>(QuackStateRef {state});
	extension.Register(active);

	auto cancel = TableFunction::Create(factory);
	cancel.SetName("quack_cancel")
	    .SetBindCallback(CancelBind)
	    .SetInitGlobalCallback(OnceInit)
	    .SetExecCallback(CancelExec);
	cancel.GetSignature()
	    .AddParameter("catalog", varchar, FunctionParameterKind::POSITIONAL_ONLY)
	    .AddParameter("connection_id", varchar, FunctionParameterKind::POSITIONAL_ONLY);
	extension.Register(cancel);

	auto identify = TableFunction::Create(factory);
	identify.SetName("quack_identify").SetBindCallback(IdentifyBind).SetExecCallback(NothingExec);
	for (auto name : {"name", "provider", "hostname", "region", "meta"}) {
		identify.GetSignature().AddParameter(name, varchar, null_varchar, named);
	}
	extension.Register(identify);

	auto check_token = ScalarFunction::Create(factory);
	check_token.SetName("quack_check_token").SetExecCallback(CheckTokenExec).SetStability(FunctionStability::VOLATILE);
	check_token.GetSignature()
	    .AddParameter("connection_id", varchar)
	    .AddParameter("auth_string", varchar)
	    .AddParameter("token", varchar)
	    .SetReturnType(boolean);
	extension.Register(check_token);

	auto nop_authorization = ScalarFunction::Create(factory);
	nop_authorization.SetName("quack_nop_authorization")
	    .SetExecCallback(NopAuthorizationExec)
	    .SetStability(FunctionStability::VOLATILE);
	nop_authorization.GetSignature()
	    .AddParameter("connection_id", varchar)
	    .AddParameter("query", varchar)
	    .SetReturnType(varchar);
	extension.Register(nop_authorization);

	auto connection_id = ScalarFunction::Create(factory);
	connection_id.SetName("quack_connection_id")
	    .SetExecCallback(ConnectionIdExec)
	    .SetStability(FunctionStability::VOLATILE);
	connection_id.GetSignature().AddParameter("catalog", varchar).SetReturnType(varchar);
	extension.Register(connection_id);

	auto uri_parser = ScalarFunction::Create(factory);
	uri_parser.SetName("quack_uri_parser").SetExecCallback(UriParserExec);
	uri_parser.GetSignature()
	    .AddParameter("uri", varchar)
	    .AddParameter("ssl", boolean)
	    .SetReturnType(factory.ParseType("STRUCT(host VARCHAR, port USMALLINT, ipv6 "
	                                     "BOOLEAN, ssl BOOLEAN, url VARCHAR)"));
	extension.Register(uri_parser);

	auto secret = SecretFunction::Create(factory);
	secret.SetType(QUACK_SECRET_TYPE)
	    .SetProvider("config")
	    .SetDefault()
	    .AddNamedParameter("token", varchar)
	    .AddNamedParameter("extra_http_headers", factory.ParseType("MAP(VARCHAR, VARCHAR)"))
	    .AddNamedParameter("ssl_fingerprint", varchar)
	    .SetCreateCallback(CreateQuackSecret);
	extension.Register(secret);

	auto u64 = [&](uint64_t value) {
		return Value::Create(factory, value);
	};
	auto text = [&](const std::string &value) {
		return Value::Create(factory, varchar_t(value));
	};
	AddOption(extension, factory, "quack_authentication_function", "VARCHAR", text("quack_check_token"),
	          "Name of a callback function for authentication", true);
	AddOption(extension, factory, "quack_authorization_function", "VARCHAR", text("quack_nop_authorization"),
	          "Name of a callback function for authorization", true);
	AddOption(extension, factory, "quack_prepare_inline_rows", "UBIGINT", u64(QUACK_PREPARE_INLINE_ROWS_DEFAULT),
	          "Rows returned inline in the PREPARE response before the remainder "
	          "is left to FETCH; drains whole "
	          "batches, so it may overshoot to a batch boundary",
	          true);
	AddOption(extension, factory, "quack_fetch_read_ahead", "UBIGINT", u64(0),
	          "FETCH requests kept in flight ahead of the scan (0 = number of "
	          "async threads). This port fetches "
	          "sequentially and ignores it");
	AddOption(extension, factory, "quack_target_batch_bytes", "UBIGINT", u64(QUACK_TARGET_BATCH_BYTES_DEFAULT),
	          "Target in-memory size of one batch (one wire message payload); "
	          "batches are cut when they reach "
	          "this size");
	AddOption(extension, factory, "quack_rebalance_buffer_bytes", "UBIGINT", u64(64 * 1024 * 1024),
	          "Bytes an insert buffers before it waits for its sends to catch up "
	          "(0 = unlimited)");
	AddOption(extension, factory, "quack_debug_duplicate_sends", "UBIGINT", u64(0),
	          "DEBUG SETTING: send every SEND_DATA batch two times, imitating a "
	          "transport retry");
	AddOption(extension, factory, "quack_debug_drop_batch", "UBIGINT", u64(0),
	          "DEBUG SETTING: do not send the SEND_DATA batch with this dense "
	          "index (0 = off)");
	AddOption(extension, factory, "quack_debug_send_delay_ms", "UBIGINT", u64(0),
	          "DEBUG SETTING: max random delay in ms before a SEND_DATA request "
	          "goes out");
	AddOption(extension, factory, "quack_debug_fetch_delay_ms", "UBIGINT", u64(0),
	          "DEBUG SETTING: unused by this port");
	AddOption(extension, factory, "quack_debug_emit_delay_ms", "UBIGINT", u64(0), "DEBUG SETTING: unused by this port");
	AddOption(extension, factory, "quack_server_stream_buffer_bytes", "UBIGINT",
	          u64(QUACK_SERVER_STREAM_BUFFER_BYTES_DEFAULT),
	          "Server-side per-stream byte budget: FETCH counts serialized "
	          "payload bytes, INSERT counts decoded "
	          "chunks; 0 disables the limit",
	          true);
	AddOption(extension, factory, "quack_server_max_connections", "UBIGINT", u64(1024),
	          "Maximum concurrent connections the RPC server accepts; beyond "
	          "this new connections are refused",
	          true);
	AddOption(extension, factory, "quack_server_keep_alive_timeout", "UBIGINT", u64(300),
	          "Seconds an idle keep-alive connection is kept open by the RPC server", true);
	const char *env_client_id = std::getenv("QUACK_CLIENT_ID");
	AddOption(extension, factory, "quack_default_client_id", "VARCHAR",
	          text(env_client_id ? std::string(env_client_id) : RandomToken()),
	          "client_id used when ATTACH / quack_query omit one; precomputed at load "
	          "from $QUACK_CLIENT_ID "
	          "(empty opts out) or a random per-instance id. Set to '' to opt out.",
	          true);
	{
		auto option = CustomOption::Create(factory);
		option.SetName("quack_default_heartbeat_timeout")
		    .SetType(ubigint)
		    .SetDefaultValue(u64(60))
		    .SetDescription("Heartbeat lease timeout in seconds requested by "
		                    "clients when ATTACH / quack_query "
		                    "omit heartbeat_timeout")
		    .SetUpdateCallback(ValidateHeartbeatSetting);
		extension.Register(option);
	}
	AddOption(extension, factory, "quack_enable_reconnects", "BOOLEAN", Value::Create(factory, false),
	          "Enable reconnect support (clients acknowledge results, the server "
	          "caches the last result until acknowledged)",
	          true);
	AddOption(extension, factory, "quack_cache_max_rows", "UBIGINT", u64(100000),
	          "Maximum rows the server retains in the result cache (0 = unlimited)", true);
	AddOption(extension, factory, "quack_result_ttl", "UBIGINT", u64(3600),
	          "Seconds an idle cached result is kept before it is dropped (0 = never)", true);
	auto now_us =
	    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
	        .count();
	AddOption(extension, factory, "quack_loaded_at_us", "BIGINT", Value::Create(factory, static_cast<int64_t>(now_us)),
	          "Epoch microseconds at extension load");
	AddOption(extension, factory, "whoami_name", "VARCHAR", text(""), "Human-readable name for this node");
	AddOption(extension, factory, "whoami_provider", "VARCHAR", text(""),
	          "Deployment provider (ec2, docker, local, ...)");
	AddOption(extension, factory, "whoami_hostname", "VARCHAR", text(""), "Network hostname / public address");
	AddOption(extension, factory, "whoami_region", "VARCHAR", text(""), "Deployment region");
	AddOption(extension, factory, "whoami_started_at", "VARCHAR", text(""), "Node start time (ISO-8601 TIMESTAMP)");
	AddOption(extension, factory, "whoami_meta", "VARCHAR", text("{}"), "Provider-specific metadata as JSON");

	auto whoami = MacroFunction::CreateTable(factory);
	whoami.SetName("whoami").SetBody(WHOAMI_SQL);
	extension.Register(whoami);
}

} // namespace quack
