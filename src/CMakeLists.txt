# Originally based on kerang (https://github.com/secona/kerang),
# licensed under the Apache License, Version 2.0.
# Modified by Tuan Anh Ho (2026) for SandboxShell.

add_subdirectory(parser)
add_subdirectory(sandbox)
add_subdirectory(cli)
add_subdirectory(completion)

add_executable(sandboxshell main.c)
target_link_libraries(sandboxshell PRIVATE parser_lib sandbox_lib cli_lib completion_lib)
add_dependencies(sandboxshell sandbox_preload)

if(CMAKE_BUILD_TYPE MATCHES "Debug")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Werror -fsanitize=undefined -fsanitize=address")
    target_link_options(sandboxshell BEFORE PUBLIC -fsanitize=undefined PUBLIC -fsanitize=address)
endif()