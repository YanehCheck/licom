# General warnings, used by all project targets
add_library(licom_options INTERFACE)
add_library(licom::options ALIAS licom_options)

if(MSVC)
  if(LICOM_UBSAN OR LICOM_TSAN)
    message(FATAL_ERROR "MSVC supports only LICOM_ASAN")
  endif()
  if(LICOM_ASAN)
    # ASan is incompatible with /RTC1 and incremental linking
    string(REPLACE "/RTC1" "" CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
    # Directory-wide, so FetchContent'd GoogleTest is built with the same setting
    add_compile_options(/fsanitize=address)
    add_link_options(/INCREMENTAL:NO)
  endif()
else()
  target_compile_options(licom_options INTERFACE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow
    -Wcast-align -Wundef -Wdouble-promotion -Wformat=2 -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual
    $<$<CXX_COMPILER_ID:GNU>:-Wnull-dereference -Wuseless-cast -Wlogical-op -Wduplicated-cond>
    -ffunction-sections -fdata-sections
    $<$<BOOL:${LICOM_WERROR}>:-Werror>)
  if(NOT APPLE)
    target_link_options(licom_options INTERFACE -Wl,--gc-sections)
  endif()
endif()

# Flags that mirror the embedded targets (core only, not the tests)
add_library(licom_embedded INTERFACE)
add_library(licom::embedded ALIAS licom_embedded)
if(MSVC)
  target_compile_options(licom_embedded INTERFACE /EHs-c- /GR- /wd4577)
  target_compile_definitions(licom_embedded INTERFACE _HAS_EXCEPTIONS=0)
else()
  target_compile_options(licom_embedded INTERFACE -fno-exceptions -fno-rtti)
endif()

# Sanitizers
if(LICOM_ASAN OR LICOM_UBSAN OR LICOM_TSAN)
  if(MSVC)
    if(LICOM_UBSAN OR LICOM_TSAN)
      message(FATAL_ERROR "MSVC supports only LICOM_ASAN")
    endif()
  else()
    set(_san "")
    if(LICOM_ASAN)
      list(APPEND _san address)
    endif()
    if(LICOM_UBSAN)
      list(APPEND _san undefined)
    endif()
    if(LICOM_TSAN)
      list(APPEND _san thread)
    endif()
    list(JOIN _san "," _san_arg)
    target_compile_options(licom_options INTERFACE -fsanitize=${_san_arg} -fno-omit-frame-pointer)
    target_link_options(licom_options INTERFACE -fsanitize=${_san_arg})
  endif()
endif()
