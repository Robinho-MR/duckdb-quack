cmake_minimum_required(VERSION 3.5...3.29)

project(QuackExtension)

# The quack extension is written against DuckDB's stable C++ API only
# (tools/cpp/duckdb_cpp.hpp): it includes nothing of the engine. It is built
# twice from the same sources: quack_extension, a static archive linked into the
# DuckDB binaries, and quack_loadable_extension (quack.duckdb_extension), which
# routes every engine call through the extension vtable.

set_extension_version_sources(quack)

# OpenSSL: the server listens over HTTPS (httplib's SSLServer), the client
# verifies or pins the server certificate, and the server generates its own
# self-signed keys.
if(MINGW)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()
find_package(OpenSSL REQUIRED)

set(QUACK_INCLUDE_DIRS
    ${CMAKE_CURRENT_LIST_DIR}/src/v2/include ${DUCKDB_MODULE_BASE_DIR}/tools/cpp
    ${DUCKDB_MODULE_BASE_DIR}/third_party/httplib ${OPENSSL_INCLUDE_DIR})

set(QUACK_EXTENSION_FILES
    src/v2/quack_catalog.cpp
    src/v2/quack_client.cpp
    src/v2/quack_extension.cpp
    src/v2/quack_functions.cpp
    src/v2/quack_http.cpp
    src/v2/quack_log.cpp
    src/v2/quack_server.cpp
    src/v2/quack_uri.cpp
    src/v2/quack_wire.cpp)

build_static_extension_capi_unstable(quack "" ${QUACK_EXTENSION_FILES})
target_include_directories(quack_extension PRIVATE ${QUACK_INCLUDE_DIRS})
# Every TU must agree on this: it selects the duckdb_httplib_openssl namespace
target_compile_definitions(quack_extension PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(quack_extension duckdb_cpp_api ${OPENSSL_LIBRARIES})

if(EMSCRIPTEN OR WASM_LOADABLE_EXTENSIONS)
  build_loadable_extension_capi_unstable(
    quack "" ${QUACK_EXTENSION_FILES} ${DUCKDB_MODULE_BASE_DIR}/tools/cpp/duckdb_cpp.cpp)
else()
  build_loadable_extension_capi_unstable(quack "" ${QUACK_EXTENSION_FILES})
  target_link_libraries(quack_loadable_extension duckdb_cpp_api_loadable)
endif()
target_compile_definitions(quack_loadable_extension
                           PRIVATE DUCKDB_CPP_API_LOADABLE CPPHTTPLIB_OPENSSL_SUPPORT)
target_include_directories(quack_loadable_extension PRIVATE ${QUACK_INCLUDE_DIRS})
target_link_libraries(quack_loadable_extension ${OPENSSL_LIBRARIES})

# On macOS, httplib (with OpenSSL support) loads root certificates from the
# system keychain, which references CoreFoundation and Security symbols.
if(APPLE)
  find_library(COREFOUNDATION_FRAMEWORK CoreFoundation)
  find_library(SECURITY_FRAMEWORK Security)
  target_link_libraries(quack_extension ${COREFOUNDATION_FRAMEWORK} ${SECURITY_FRAMEWORK})
  target_link_libraries(quack_loadable_extension ${COREFOUNDATION_FRAMEWORK} ${SECURITY_FRAMEWORK})
endif()

install(
  TARGETS quack_extension
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
