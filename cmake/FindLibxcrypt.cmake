include(FindPackageHandleStandardArgs)

find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(_PC_LIBXCRYPT QUIET libxcrypt)
    if(NOT _PC_LIBXCRYPT_FOUND)
        pkg_check_modules(_PC_LIBXCRYPT QUIET libcrypt)
    endif()
endif()

find_path(Libxcrypt_INCLUDE_DIR
    NAMES crypt.h
    HINTS ${_PC_LIBXCRYPT_INCLUDE_DIRS}
)

find_library(Libxcrypt_LIBRARY
    NAMES crypt
    HINTS ${_PC_LIBXCRYPT_LIBRARY_DIRS}
)

if(_PC_LIBXCRYPT_VERSION)
    set(Libxcrypt_VERSION "${_PC_LIBXCRYPT_VERSION}")
endif()

find_package_handle_standard_args(Libxcrypt
    REQUIRED_VARS Libxcrypt_LIBRARY Libxcrypt_INCLUDE_DIR
    VERSION_VAR Libxcrypt_VERSION
)

if(Libxcrypt_FOUND)
    set(Libxcrypt_LIBRARIES "${Libxcrypt_LIBRARY}")
    set(Libxcrypt_INCLUDE_DIRS "${Libxcrypt_INCLUDE_DIR}")
    if(NOT TARGET Libxcrypt::crypt)
        add_library(Libxcrypt::crypt UNKNOWN IMPORTED)
        set_target_properties(Libxcrypt::crypt PROPERTIES
            IMPORTED_LOCATION "${Libxcrypt_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${Libxcrypt_INCLUDE_DIR}"
        )
    endif()
endif()

mark_as_advanced(Libxcrypt_INCLUDE_DIR Libxcrypt_LIBRARY)
