find_package(CMocka REQUIRED)

add_executable(test_parser test_parser.c)
target_link_libraries(test_parser PRIVATE parser_lib cmocka)
add_test(NAME test_parser COMMAND test_parser)

add_executable(test_tokenizer test_tokenizer.c)
target_link_libraries(test_tokenizer PRIVATE parser_lib cmocka)
add_test(NAME test_tokenizer COMMAND test_tokenizer)

add_executable(test_sandbox test_sandbox.c)
target_link_libraries(test_sandbox PRIVATE sandbox_lib)
add_test(NAME test_sandbox COMMAND test_sandbox)

add_executable(test_transaction test_transaction.c)
target_link_libraries(test_transaction PRIVATE sandbox_lib)
add_test(NAME test_transaction COMMAND test_transaction)

add_executable(test_cli_args test_cli_args.c)
target_link_libraries(test_cli_args PRIVATE cli_lib)
add_test(NAME test_cli_args COMMAND test_cli_args)

add_executable(test_autocomplete test_autocomplete.c)
target_link_libraries(test_autocomplete PRIVATE completion_lib)
add_test(NAME test_autocomplete COMMAND test_autocomplete)

add_executable(test_integration test_integration.c)
target_link_libraries(test_integration PRIVATE sandbox_lib)
add_test(NAME test_integration COMMAND test_integration)

add_executable(test_container test_container.c)
target_link_libraries(test_container PRIVATE sandbox_lib cmocka)
add_test(NAME test_container COMMAND test_container)
