licom_add_test(unit_tests
  core/peer_test.cpp

  core/state/request_table_test.cpp
  core/state/rx_queue_test.cpp

  core/helpers/span_test.cpp
  core/helpers/wrap_sequence_test.cpp
  core/helpers/endian_test.cpp
  core/helpers/nonce_test.cpp

  core/types/priority_test.cpp
  core/types/base_test.cpp
  core/types/security_test.cpp

  core/security/crc32_test.cpp
  core/security/key_store_test.cpp

  core/services/rpc_test.cpp

  core/wire/capabilities_test.cpp
  core/wire/header_test.cpp
  core/wire/sections_test.cpp
  core/wire/message_test.cpp

  core/simpleargs/half_test.cpp
  core/simpleargs/reader_test.cpp
  core/simpleargs/roundtrip_test.cpp
  core/simpleargs/type_test.cpp
  core/simpleargs/writer_test.cpp
)

licom_add_test(sim_tests
  sim/sim_harness_test.cpp
  sim/node_identity_test.cpp
  sim/node_pubsub_test.cpp
  sim/node_requests_test.cpp
  sim/node_reliability_test.cpp
  sim/node_rx_pipeline_test.cpp
  sim/node_lifecycle_test.cpp
  sim/node_timing_test.cpp
  sim/node_priority_test.cpp
  sim/node_security_test.cpp
  sim/node_rpc_test.cpp
  sim/node_param_test.cpp
  sim/node_diag_test.cpp
  sim/node_ota_test.cpp
  sim/node_permissions_test.cpp
)

target_include_directories(sim_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(LICOM_BUILD_MBEDTLS_BACKEND)
  target_link_libraries(sim_tests PRIVATE licom_mbedtls)
  target_compile_definitions(sim_tests PRIVATE LICOM_TEST_WITH_MBEDTLS=1)
endif()

if(WIN32 AND TARGET licom_win)
  licom_add_test(win_port_tests
    ports/win_port_test.cpp
  )
  target_link_libraries(win_port_tests PRIVATE licom::win)
endif()
