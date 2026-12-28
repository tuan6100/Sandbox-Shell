include(CheckIncludeFile)
add_library(sandbox_lib STATIC sandbox.c transaction.c container.c unotify.c)
target_include_directories(sandbox_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
check_include_file("crypt.h" HAVE_CRYPT_H)
find_library(CRYPT_LIBRARY NAMES crypt)
if(HAVE_CRYPT_H AND CRYPT_LIBRARY)
    target_compile_definitions(sandbox_lib PRIVATE SANDBOX_HAVE_CRYPT=1)
    target_link_libraries(sandbox_lib PUBLIC ${CRYPT_LIBRARY})
endif()

add_library(sandbox_preload SHARED preload.c)
set_target_properties(sandbox_preload PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    OUTPUT_NAME "sandbox_preload"
)
target_link_libraries(sandbox_preload PRIVATE ${CMAKE_DL_LIBS})
