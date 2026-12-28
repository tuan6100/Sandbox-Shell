include(CheckIncludeFile)
include(GNUInstallDirs)

set(SANDBOX_PRELOAD_SUBDIR "${CMAKE_INSTALL_LIBDIR}/sandboxshell")
set(SANDBOX_PRELOAD_INSTALL_DIR "${CMAKE_INSTALL_FULL_LIBDIR}/sandboxshell")
file(RELATIVE_PATH SANDBOX_PRELOAD_REL_LIBDIR
    "${CMAKE_INSTALL_FULL_BINDIR}"
    "${SANDBOX_PRELOAD_INSTALL_DIR}"
)

add_library(sandbox_lib STATIC sandbox.c transaction.c container.c unotify.c)
target_include_directories(sandbox_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(sandbox_lib PRIVATE
    SANDBOX_PRELOAD_REL_LIBDIR="${SANDBOX_PRELOAD_REL_LIBDIR}"
    SANDBOX_PRELOAD_INSTALL_DIR="${SANDBOX_PRELOAD_INSTALL_DIR}"
)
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

install(TARGETS sandbox_preload
    LIBRARY DESTINATION "${SANDBOX_PRELOAD_SUBDIR}"
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                GROUP_READ GROUP_EXECUTE
                WORLD_READ WORLD_EXECUTE
)
