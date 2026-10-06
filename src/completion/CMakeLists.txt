add_library(completion_lib STATIC autocomplete.c)
target_include_directories(completion_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
