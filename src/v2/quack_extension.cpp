#include "duckdb_cpp_extension.hpp"
#include "quack_log.hpp"

#include "quack_common.hpp"

using namespace duckdb::cxx;

DUCKDB_CPP_EXTENSION_ENTRYPOINT(Extension &extension, Context &context) {
	auto &factory = context.GetFactory();
	auto state = std::make_shared<quack::QuackState>();
	state->server_hmac_key = quack::RandomToken() + quack::RandomToken();
	quack::RegisterQuackLogType(extension, factory);
	quack::RegisterQuackFunctions(extension, factory, state);
	quack::RegisterQuackCatalog(extension, factory, state);
}
