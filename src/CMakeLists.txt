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

set(_want_sanitizers OFF)
if(SANDBOX_ENABLE_SANITIZERS STREQUAL "ON")
    set(_want_sanitizers ON)
elseif(SANDBOX_ENABLE_SANITIZERS STREQUAL "AUTO" AND CMAKE_BUILD_TYPE MATCHES "Debug")
    set(_want_sanitizers ON)
endif()

if(_want_sanitizers)
    include(CheckCSourceCompiles)
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=address,undefined")
    set(CMAKE_REQUIRED_LINK_OPTIONS "-fsanitize=address,undefined")
    check_c_source_compiles("int main() { return 0; }" SANDBOX_HAS_SANITIZERS)
    unset(CMAKE_REQUIRED_FLAGS)
    unset(CMAKE_REQUIRED_LINK_OPTIONS)
    if(SANDBOX_HAS_SANITIZERS)
        foreach(_t IN ITEMS parser_lib sandbox_lib cli_lib completion_lib sandboxshell)
            target_compile_options(${_t} PRIVATE -fno-omit-frame-pointer -fsanitize=undefined -fsanitize=address)
            target_link_options(${_t} PUBLIC -fsanitize=undefined -fsanitize=address)
        endforeach()
        target_compile_options(sandboxshell PRIVATE -Werror)
    elseif(CMAKE_BUILD_TYPE MATCHES "Debug")
        target_compile_options(sandboxshell PRIVATE -Werror)
    endif()
elseif(CMAKE_BUILD_TYPE MATCHES "Debug")
    target_compile_options(sandboxshell PRIVATE -Werror)
endif()

if(SANDBOX_ENABLE_COVERAGE AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    foreach(_t IN ITEMS parser_lib sandbox_lib cli_lib completion_lib sandboxshell)
        target_compile_options(${_t} PRIVATE -O0 -g --coverage)
        target_link_options(${_t} PUBLIC --coverage)
    endforeach()
endif()

include(GNUInstallDirs)
install(TARGETS sandboxshell RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})