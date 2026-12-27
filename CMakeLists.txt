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
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_subdirectory(src)

enable_testing()
add_subdirectory(tests)
