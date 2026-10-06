add_subdirectory(parser)
add_subdirectory(sandbox)
add_subdirectory(cli)
add_subdirectory(completion)

add_executable(sandboxshell main.c)
target_link_libraries(sandboxshell PRIVATE parser_lib sandbox_lib cli_lib completion_lib)
