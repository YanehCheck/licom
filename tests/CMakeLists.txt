licom_add_test(core_tests
  core/helpers/span_test.cpp
  core/helpers/wrap_sequence_test.cpp
  core/helpers/endian_test.cpp

  core/types/priority_test.cpp
  core/types/base_test.cpp
  core/types/security_test.cpp

  core/wire/capabilities_test.cpp
  core/wire/header_test.cpp
  core/wire/sections_test.cpp

  core/simpleargs/half_test.cpp
  core/simpleargs/reader_test.cpp
  core/simpleargs/roundtrip_test.cpp
  core/simpleargs/type_test.cpp
  core/simpleargs/writer_test.cpp
)
