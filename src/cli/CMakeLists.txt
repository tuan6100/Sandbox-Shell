add_library(cli_lib STATIC cli_args.c)
target_include_directories(cli_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
