# Originally based on kerang (https://github.com/secona/kerang),
# licensed under the Apache License, Version 2.0.
# Modified by Tuan Anh Ho (2026) for SandboxShell.

cmake_minimum_required(VERSION 3.20)
project(SandboxShell
        VERSION 0.0.1
        DESCRIPTION "A simple CLI tool for creating a sandbox environment for your shell"
        LANGUAGES C
)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(CMAKE_VERSION VERSION_LESS "3.27" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    include(CheckCCompilerFlag)
    check_c_compiler_flag("-std=gnu23" COMPILER_SUPPORTS_GNU23)
    if(COMPILER_SUPPORTS_GNU23)
        add_compile_options($<$<COMPILE_LANGUAGE:C>:-std=gnu23>)
    endif()
endif()
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(SANDBOX_ENABLE_SANITIZERS "AUTO" CACHE STRING
    "Enable ASan+UBSan on sandboxshell and static libraries: AUTO (ON for Debug), ON, or OFF")
set_property(CACHE SANDBOX_ENABLE_SANITIZERS PROPERTY STRINGS AUTO ON OFF)

option(SANDBOX_ENABLE_COVERAGE "Enable GCC/Clang --coverage instrumentation for C libraries" OFF)

add_subdirectory(src)

enable_testing()
add_subdirectory(tests)
