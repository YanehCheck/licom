include(FetchContent)
FetchContent_Declare(googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)
include(GoogleTest)

function(licom_add_test name)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE licom::core licom::options GTest::gtest_main)
  gtest_discover_tests(${name})
endfunction()