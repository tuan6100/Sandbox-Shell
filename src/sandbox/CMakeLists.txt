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

find_package(Libxcrypt QUIET)
if(NOT Libxcrypt_FOUND)
    find_program(_LIBXCRYPT_PERL perl)
    find_program(_LIBXCRYPT_MAKE NAMES gmake make)
    set(_LIBXCRYPT_CAN_BUILD FALSE)
    if(_LIBXCRYPT_PERL AND _LIBXCRYPT_MAKE)
        execute_process(
            COMMAND "${_LIBXCRYPT_PERL}" -e "use v5.14; use open qw(:std :utf8); use FindBin; use Class::Struct;"
            RESULT_VARIABLE _libxcrypt_perl_rc
            OUTPUT_QUIET ERROR_QUIET
        )
        if(_libxcrypt_perl_rc EQUAL 0)
            set(_LIBXCRYPT_CAN_BUILD TRUE)
        endif()
    endif()

    if(_LIBXCRYPT_CAN_BUILD)
        message(STATUS "SandboxShell: system Libxcrypt not found; fetching libxcrypt v4.5.2 via FetchContent")
        include(FetchContent)
        include(ExternalProject)
        FetchContent_Declare(
            libxcrypt
            URL https://github.com/besser82/libxcrypt/releases/download/v4.5.2/libxcrypt-4.5.2.tar.xz
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        )
        FetchContent_MakeAvailable(libxcrypt)

        set(_libxcrypt_install_dir "${CMAKE_CURRENT_BINARY_DIR}/libxcrypt-install")
        set(_libxcrypt_include_dir "${_libxcrypt_install_dir}/include")
        set(_libxcrypt_static_lib "${_libxcrypt_install_dir}/lib/libcrypt.a")
        file(MAKE_DIRECTORY "${_libxcrypt_include_dir}")

        ExternalProject_Add(libxcrypt_build
            SOURCE_DIR "${libxcrypt_SOURCE_DIR}"
            BINARY_DIR "${CMAKE_CURRENT_BINARY_DIR}/libxcrypt-build"
            DOWNLOAD_COMMAND ""
            UPDATE_COMMAND ""
            CONFIGURE_COMMAND
                ${CMAKE_COMMAND} -E env
                    "CC=${CMAKE_C_COMPILER}"
                    "CFLAGS=-O2 -fPIC"
                "${libxcrypt_SOURCE_DIR}/configure"
                    "--prefix=${_libxcrypt_install_dir}"
                    "--libdir=${_libxcrypt_install_dir}/lib"
                    "--enable-static"
                    "--disable-shared"
                    "--disable-werror"
                    "--silent"
            BUILD_COMMAND "${_LIBXCRYPT_MAKE}" -j
            INSTALL_COMMAND "${_LIBXCRYPT_MAKE}" install
            BUILD_BYPRODUCTS "${_libxcrypt_static_lib}"
        )

        add_library(Libxcrypt::crypt STATIC IMPORTED GLOBAL)
        set_target_properties(Libxcrypt::crypt PROPERTIES
            IMPORTED_LOCATION "${_libxcrypt_static_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_libxcrypt_include_dir}"
        )
        add_dependencies(Libxcrypt::crypt libxcrypt_build)
    else()
        message(STATUS "SandboxShell: system Libxcrypt not found and Perl build prerequisites unavailable; using runtime unix_chkpwd/su authentication")
    endif()
endif()

if(TARGET Libxcrypt::crypt)
    target_compile_definitions(sandbox_lib PRIVATE SANDBOX_HAVE_CRYPT=1)
    target_link_libraries(sandbox_lib PUBLIC Libxcrypt::crypt)
    message(STATUS "SandboxShell: direct shadow auth enabled via Libxcrypt::crypt")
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
