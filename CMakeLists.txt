cmake_minimum_required(VERSION 3.22)
project(TracerZero VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TZ_BUILD_CLI   "Build the tracerzero-cli tool" ON)
option(TZ_BUILD_TESTS "Build unit tests" ON)
option(TZ_BUILD_APP   "Build the LVGL app (fetches LVGL)" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(CURL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(SQLite3 REQUIRED)
pkg_check_modules(MAXMINDDB REQUIRED IMPORTED_TARGET libmaxminddb)
find_package(nlohmann_json 3.9 REQUIRED)

add_subdirectory(src/core)

if(TZ_BUILD_CLI)
  add_subdirectory(src/cli)
endif()

if(TZ_BUILD_APP)
  add_subdirectory(src/app)
  include(cmake/package.cmake)
endif()

if(TZ_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
