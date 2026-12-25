set(LICOM_CORE_DIR ${CMAKE_CURRENT_LIST_DIR})
set(LICOM_CORE_SOURCES
  ${LICOM_CORE_DIR}/src/node.cpp

  ${LICOM_CORE_DIR}/src/wire/header.cpp
  ${LICOM_CORE_DIR}/src/wire/sections.cpp
  ${LICOM_CORE_DIR}/src/wire/capabilities.cpp
  ${LICOM_CORE_DIR}/src/wire/message.cpp
)
set(LICOM_CORE_SIMPLEARGS_SOURCES
  ${LICOM_CORE_DIR}/src/simpleargs/half.cpp
  ${LICOM_CORE_DIR}/src/simpleargs/reader.cpp
  ${LICOM_CORE_DIR}/src/simpleargs/writer.cpp
)
set(LICOM_CORE_SECURITY_SOURCES
  ${LICOM_CORE_DIR}/src/security/crc32.cpp
  ${LICOM_CORE_DIR}/src/security/key_store.cpp
  ${LICOM_CORE_DIR}/src/security/nonce.cpp
)
set(LICOM_CORE_TIMING_SOURCES   )
