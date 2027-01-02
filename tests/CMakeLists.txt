# Originally based on kerang (https://github.com/secona/kerang),
# licensed under the Apache License, Version 2.0.
# Modified by Tuan Anh Ho (2026) for SandboxShell.

enable_language(CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(GTest QUIET)
if(NOT GTest_FOUND)
    message(STATUS "SandboxShell: system GTest not found; fetching GoogleTest v1.18.0 via FetchContent")
    include(FetchContent)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG v1.18.0
        GIT_SHALLOW TRUE
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()

include(GoogleTest)

function(add_sandbox_gtest target_name source_file)
    add_executable(${target_name} ${source_file})
    target_link_libraries(${target_name} PRIVATE ${ARGN} GTest::gtest_main)
    gtest_discover_tests(${target_name})
endfunction()

add_sandbox_gtest(test_tokenizer test_tokenizer.cpp parser_lib)
add_sandbox_gtest(test_parser test_parser.cpp parser_lib)
add_sandbox_gtest(test_autocomplete test_autocomplete.cpp completion_lib)
add_sandbox_gtest(test_cli_args test_cli_args.cpp cli_lib)
add_sandbox_gtest(test_sandbox test_sandbox.cpp sandbox_lib)
add_sandbox_gtest(test_transaction test_transaction.cpp sandbox_lib)
add_sandbox_gtest(test_container test_container.cpp sandbox_lib)
add_sandbox_gtest(test_unotify test_unotify.cpp sandbox_lib)
add_dependencies(test_container sandbox_preload)
