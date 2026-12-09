#pragma once

// ---- Compiler detection ---------------------------------------------------------
#if defined(_MSC_VER) && !defined(__clang__)
#define LICOM_COMPILER_MSVC 1
#elif defined(__clang__)
#define LICOM_COMPILER_CLANG 1
#elif defined(__GNUC__)
#define LICOM_COMPILER_GCC 1
#else
#error "Unsupported compiler"
#endif

// ---- Endianness detection ------------------------------------------------------

#if defined(_MSC_VER) || (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define LICOM_LITTLE_ENDIAN 1
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define LICOM_LITTLE_ENDIAN 0
#else
#error "Cannot determine the byte order of the target"
#endif

// ---- Language level -------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#define LICOM_CPLUSPLUS _MSVC_LANG // __cplusplus is 199711L unless /Zc:__cplusplus
#else
#define LICOM_CPLUSPLUS __cplusplus
#endif
static_assert(LICOM_CPLUSPLUS >= 201703L, "LiCoM requires C++17");

// ---- Inlining -------------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#define LICOM_FORCE_INLINE __forceinline
#define LICOM_NOINLINE __declspec(noinline)
#else
#define LICOM_FORCE_INLINE inline __attribute__((always_inline))
#define LICOM_NOINLINE __attribute__((noinline))
#endif

// ---- Branch hints ---------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#define LICOM_LIKELY(x) (x)
#define LICOM_UNLIKELY(x) (x)
#else
#define LICOM_LIKELY(x) __builtin_expect(!!(x), 1)
#define LICOM_UNLIKELY(x) __builtin_expect(!!(x), 0)
#endif

// ---- Unreachable code -------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#define LICOM_UNREACHABLE() __assume(0)
#else
#define LICOM_UNREACHABLE() __builtin_unreachable()
#endif

// ---- Trap / Fast fail -------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#include <intrin.h>
#define LICOM_TRAP() __fastfail(FAST_FAIL_FATAL_APP_EXIT)
#else
#define LICOM_TRAP() __builtin_trap()
#endif

// ---- Placement and attributes ---------------------------------------------------------
// Code or data that must be in fast memory on a target (ESP-IDF: IRAM_ATTR / DRAM_ATTR).
#if defined(ESP_PLATFORM)
#include "esp_attr.h"
#define LICOM_FAST_CODE IRAM_ATTR
#define LICOM_FAST_DATA DRAM_ATTR
#else
#define LICOM_FAST_CODE
#define LICOM_FAST_DATA
#endif

#if defined(LICOM_COMPILER_MSVC)
#define LICOM_ALIGNED(n) __declspec(align(n))
#else
#define LICOM_ALIGNED(n) __attribute__((aligned(n)))
#endif

// ---- Warning control ------------------------------------------------------------------
#if defined(LICOM_COMPILER_MSVC)
#define LICOM_DIAG_PUSH() __pragma(warning(push))
#define LICOM_DIAG_POP() __pragma(warning(pop))
#define LICOM_DIAG_IGNORE_MSVC(n) __pragma(warning(disable : n))
#define LICOM_DIAG_IGNORE_GNU(w)
#else
#define LICOM_DIAG_PUSH() _Pragma("GCC diagnostic push")
#define LICOM_DIAG_POP() _Pragma("GCC diagnostic pop")
#define LICOM_DIAG_IGNORE_MSVC(n)
#define LICOM_DIAG_IGNORE_GNU(w) _Pragma(LICOM_STRINGIFY(GCC diagnostic ignored w))
#endif

// ---- Token helpers ----------------------------------------------------------------------
#define LICOM_STRINGIFY_IMPL(x) #x
#define LICOM_STRINGIFY(x) LICOM_STRINGIFY_IMPL(x)
#define LICOM_CONCAT_IMPL(a, b) a##b
#define LICOM_CONCAT(a, b) LICOM_CONCAT_IMPL(a, b)
