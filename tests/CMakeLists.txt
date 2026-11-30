find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(TZ_TEST_DATA ${CMAKE_CURRENT_BINARY_DIR}/data)
add_custom_command(
  OUTPUT ${TZ_TEST_DATA}/test-city.mmdb ${TZ_TEST_DATA}/test-asn.mmdb
         ${TZ_TEST_DATA}/test-city.mmdb.gz ${TZ_TEST_DATA}/test-city.tar.gz
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/data/make_test_data.py ${TZ_TEST_DATA}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/data/make_test_data.py
  COMMENT "Generating test GeoIP databases")
add_custom_target(tz_test_data DEPENDS ${TZ_TEST_DATA}/test-city.mmdb)

add_executable(tz_tests
  unit/main.cpp
  unit/test_util.cpp
  unit/test_net.cpp
  unit/test_intel.cpp
  unit/test_store.cpp
  unit/test_geo.cpp
  unit/test_trace.cpp
)
add_dependencies(tz_tests tz_test_data)
target_link_libraries(tz_tests PRIVATE tzcore)
target_compile_definitions(tz_tests PRIVATE TZ_TEST_DATA="${TZ_TEST_DATA}")
add_test(NAME unit COMMAND tz_tests)

if(TZ_BUILD_APP)
  add_executable(tz_app_tests
    unit/main.cpp
    unit/test_keys.cpp
    unit/test_map.cpp
    unit/test_app.cpp
  )
  target_link_libraries(tz_app_tests PRIVATE tzui)
  target_compile_definitions(tz_app_tests PRIVATE TZ_TEST_DATA="${TZ_TEST_DATA}")
  add_dependencies(tz_app_tests tz_test_data)
  add_test(NAME app COMMAND tz_app_tests)
endif()
