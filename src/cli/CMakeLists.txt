add_executable(tracerzero-cli main.cpp)
target_link_libraries(tracerzero-cli PRIVATE tzcore)
target_compile_options(tracerzero-cli PRIVATE -Wall -Wextra)
install(TARGETS tracerzero-cli RUNTIME DESTINATION bin)
