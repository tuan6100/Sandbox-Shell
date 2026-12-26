add_library(sandbox_lib STATIC sandbox.c transaction.c container.c unotify.c)
target_include_directories(sandbox_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# crypt(3) is used in Sandbox_commit() for shadow-based password verification.
# On glibc >= 2.38 it is part of libc; on older distros link explicitly.
find_library(CRYPT_LIBRARY NAMES crypt)
if(CRYPT_LIBRARY)
    target_link_libraries(sandbox_lib PUBLIC ${CRYPT_LIBRARY})
endif()

# Distro-agnostic LD_PRELOAD fallback library used when seccomp_unotify
# returns EBUSY (e.g. WSL2 or nested container runtimes with an existing
# SECCOMP_FILTER_FLAG_NEW_LISTENER). Built without sanitizers so arbitrary
# system binaries can preload it cleanly.
add_library(sandbox_preload SHARED preload.c)
set_target_properties(sandbox_preload PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    OUTPUT_NAME "sandbox_preload"
)
target_link_libraries(sandbox_preload PRIVATE ${CMAKE_DL_LIBS})
