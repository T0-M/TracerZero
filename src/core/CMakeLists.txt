add_library(tzcore STATIC
  util/latency.cpp
  util/stats.cpp
  net/interfaces.cpp
  net/ipclass.cpp
  net/http.cpp
  net/gunzip.cpp
  net/tar.cpp
  probe/probe_socket.cpp
  probe/trace_session.cpp
  enrich/resolver.cpp
  enrich/geodb.cpp
  enrich/geoip_updater.cpp
  enrich/geo_service.cpp
  enrich/geo_sanity.cpp
  intel/rate_limiter.cpp
  intel/virustotal.cpp
  intel/intel_service.cpp
  store/config.cpp
  store/cache.cpp
  store/export.cpp
  trace_model.cpp
)

target_include_directories(tzcore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(tzcore PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(tzcore PUBLIC TZ_VERSION="${PROJECT_VERSION}")
target_link_libraries(tzcore PUBLIC
  Threads::Threads
  CURL::libcurl
  ZLIB::ZLIB
  SQLite::SQLite3
  PkgConfig::MAXMINDDB
  nlohmann_json::nlohmann_json
)
