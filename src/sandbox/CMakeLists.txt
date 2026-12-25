add_library(sandbox_lib STATIC sandbox.c transaction.c container.c)
target_include_directories(sandbox_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# crypt(3) is used in Sandbox_commit() for shadow-based password verification.
# On glibc >= 2.38 it is part of libc; on older distros link explicitly.
find_library(CRYPT_LIBRARY NAMES crypt)
if(CRYPT_LIBRARY)
    target_link_libraries(sandbox_lib PUBLIC ${CRYPT_LIBRARY})
endif()
