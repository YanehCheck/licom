enable_language(C)
include(FetchContent)

if(NOT TARGET mbedcrypto)
  set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
  set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
  set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
  set(GEN_FILES OFF CACHE BOOL "" FORCE)

  FetchContent_Declare(
    mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  )
  set(MBEDTLS_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/include/licom_mbedtls_config.h"
    CACHE FILEPATH "Minimal Mbed TLS config for LiCoM" FORCE)
  FetchContent_MakeAvailable(mbedtls)
endif()

add_library(licom_mbedtls STATIC
    src/mbedtls_crypto.cpp
)

target_include_directories(licom_mbedtls
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(licom_mbedtls
    PUBLIC
        licom_core
    PRIVATE
        mbedcrypto
)
