# The on-device app: LVGL 9.5 on the framebuffer, plus a headless backend
# for screenshots (tracerzero --demo --screenshot DIR).
include(FetchContent)

set(CONFIG_LV_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CONFIG_LV_BUILD_DEMOS    OFF CACHE BOOL "" FORCE)
set(LV_BUILD_CONF_PATH "${CMAKE_CURRENT_SOURCE_DIR}/lv_conf.h" CACHE PATH "" FORCE)

# Use -DFETCHCONTENT_SOURCE_DIR_LVGL=/path/to/lvgl to build offline.
FetchContent_Declare(
  lvgl
  GIT_REPOSITORY https://github.com/lvgl/lvgl.git
  GIT_TAG        v9.5.0
  GIT_SHALLOW    TRUE
)
FetchContent_GetProperties(lvgl)
if(NOT lvgl_POPULATED)
  if(POLICY CMP0169)
    cmake_policy(PUSH)
    cmake_policy(SET CMP0169 OLD)
  endif()
  FetchContent_Populate(lvgl)
  if(POLICY CMP0169)
    cmake_policy(POP)
  endif()
endif()
add_subdirectory("${lvgl_SOURCE_DIR}" "${lvgl_BINARY_DIR}" EXCLUDE_FROM_ALL)
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15.0)
  target_compile_options(lvgl PRIVATE -Wno-stringop-overflow)
endif()
target_include_directories(lvgl PUBLIC "${lvgl_SOURCE_DIR}")

# Keyboard decoding has no LVGL dependency so the tests can use it.
add_library(tzkeys STATIC platform/keys.cpp platform/input.cpp)
target_include_directories(tzkeys PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/platform")
target_compile_options(tzkeys PRIVATE -Wall -Wextra)

file(GLOB TZ_FONT_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/*.c")
add_library(tzassets STATIC
  assets/basemap_110m.c
  assets/basemap_50m.c
  ${TZ_FONT_SOURCES})
target_include_directories(tzassets PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/assets")
target_link_libraries(tzassets PUBLIC lvgl)

add_library(tzui STATIC
  platform/display.cpp
  ui/theme.cpp
  ui/map_render.cpp
  ui/widgets.cpp
  ui/demo.cpp
  ui/app.cpp
  ui/screen_new_trace.cpp
  ui/screen_map.cpp
  ui/screen_list.cpp
  ui/screen_detail.cpp
  ui/screen_settings.cpp
  ui/screen_geoip.cpp)
target_include_directories(tzui PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/ui")
target_link_libraries(tzui PUBLIC tzcore tzkeys tzassets lvgl ZLIB::ZLIB Threads::Threads)
target_compile_options(tzui PRIVATE -Wall -Wextra)

add_executable(tracerzero main.cpp)
target_link_libraries(tracerzero PRIVATE tzui)
target_compile_options(tracerzero PRIVATE -Wall -Wextra)
install(TARGETS tracerzero RUNTIME DESTINATION bin)
