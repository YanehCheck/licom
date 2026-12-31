include(sources.cmake)

# --- Storage ----------------------------------------------------------
option(LICOM_USE_VOLATILE_STORAGE "Only utilize volatile storage" OFF)

# --- Security suite selection -----------------------------------------
option(LICOM_ENABLE_SUITE_CRC32                       "CRC32 security suite"                 ON)
option(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY "ChaCha20-Poly1305 auth-only suite"    OFF)
option(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY       "AES-128-GMAC auth-only suite"         OFF)
option(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD      "ChaCha20-Poly1305 AEAD suite"         OFF)
option(LICOM_ENABLE_SUITE_AES128_GCM_AEAD             "AES-128-GCM AEAD suite"               ON)

# --- Feature switches -------------------------------------------------
option(LICOM_ENABLE_TIMING                   "TIMING sections"                               ON)
option(LICOM_ENABLE_SECURITY                 "SECURITY section"                              ON)
option(LICOM_ENABLE_KEY_PERMISSIONS          "Key-based endpoint permission bitmasks"        ON)
option(LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE "Include default static keystore in the binary" ON)
option(LICOM_ENABLE_RPC                      "RPC service"                                   ON)
option(LICOM_ENABLE_PARAM                    "PARAM service"                                 ON)
option(LICOM_ENABLE_DIAG                     "DIAG service"                                  ON)
option(LICOM_ENABLE_LEASE                    "LEASE service"                                 ON)
option(LICOM_ENABLE_OTA                      "OTA service"                                   ON)
option(LICOM_ENABLE_SUBSCRIBER_TRACKING      "Track remote subscribers for unicast publish"  OFF)

# --- Constants --------------------------------------------------------
set(LICOM_MAX_PEERS                                 16   CACHE STRING "Max peers tracked in peer table")
set(LICOM_MAX_SUBSCRIBERS                           8    CACHE STRING "Max remote subscribers tracked per served topic")
set(LICOM_MAX_SUBSCRIPTIONS                         8    CACHE STRING "Max topics this node can locally subscribe to")
set(LICOM_MAX_PUB_TOPICS                            8    CACHE STRING "Max served topics tracked for unicast publish")
set(LICOM_MAX_INFLIGHT                              8    CACHE STRING "Max concurrent unacknowledged reliable unicasts")
set(LICOM_MAX_MESSAGE                               1472 CACHE STRING "Max message size handled (bytes)")
set(LICOM_MAX_REQUESTS                              8    CACHE STRING "Max concurrent outgoing client requests")
set(LICOM_MAX_SERVER_CONCURRENCY                    4    CACHE STRING "Max concurrent active server request handlers")
set(LICOM_MAX_UPDATE_DEADLINES                      8    CACHE STRING "Max tracked update deadlines")
set(LICOM_MAX_EXTENSIONS_PER_SECTION                4    CACHE STRING "Max modifier extensions per section")
set(LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS 0    CACHE STRING "Max security keys stored dynamically")
set(LICOM_MAX_SECURITY_KEY_LENGTH                   32   CACHE STRING "Max security key length (bytes)")

# --- RX priority queue ------------------------------------------------
set(LICOM_PRIORITY_LEVELS               4  CACHE STRING "Distinct priority levels: 1, 2, 4 or 8")
set(LICOM_RX_QUEUE_SLOTS                8  CACHE STRING "RX priority queue slots (0 disables queueing)")
set(LICOM_RX_REALTIME_RESERVED          1  CACHE STRING "Slots only REALTIME may use (ignored unless LICOM_RX_EVICT_ON_FULL is ON)")
set(LICOM_RX_INGEST_LIMIT               8  CACHE STRING "Max datagrams read between two dispatches")
set(LICOM_RX_DISPATCH_BUDGET            4  CACHE STRING "Max non-REALTIME queued messages dispatched per poll(); 0 = drain all")
set(LICOM_SCHED_BURST_LIMIT             2  CACHE STRING "Starvation prevention burst limit; 0 = strict priority")
option(LICOM_RX_EVICT_ON_FULL                 "Keep receiving when RX queue is full and drop by priority" ON)
option(LICOM_RX_IMMEDIATELY_PROCESS_CONTROL   "Handle ACK/SOLICITATION/ADVERTISEMENT-only messages on reception without queuing" ON)

# --- Validation -------------------------------------------------------
set_property(CACHE LICOM_PRIORITY_LEVELS PROPERTY STRINGS 1 2 4 8)

if(NOT LICOM_PRIORITY_LEVELS MATCHES "^(1|2|4|8)$")
  message(FATAL_ERROR "LICOM_PRIORITY_LEVELS must be 1, 2, 4 or 8")
endif()

if(LICOM_RX_QUEUE_SLOTS GREATER 255)
  message(FATAL_ERROR "LICOM_RX_QUEUE_SLOTS out of range")
endif()

if(LICOM_RX_QUEUE_SLOTS GREATER 0 AND NOT (LICOM_RX_REALTIME_RESERVED LESS LICOM_RX_QUEUE_SLOTS))
  message(FATAL_ERROR "LICOM_RX_REALTIME_RESERVED must leave an unreserved slot")
endif()

if(LICOM_RX_INGEST_LIMIT LESS 1)
  message(FATAL_ERROR "LICOM_RX_INGEST_LIMIT must be at least 1")
endif()

if(LICOM_ENABLE_SECURITY AND NOT (
    LICOM_ENABLE_SUITE_CRC32 OR
    LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY OR
    LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY OR
    LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD OR
    LICOM_ENABLE_SUITE_AES128_GCM_AEAD))
  message(FATAL_ERROR "LICOM_ENABLE_SECURITY is enabled, but no security suite is enabled")
endif()

add_library(licom_core STATIC ${LICOM_CORE_SOURCES})
add_library(licom::core ALIAS licom_core)

if(LICOM_TRANSPORT_MUST_TRACK_SUBS)
  set(LICOM_ENABLE_SUBSCRIBER_TRACKING ON)
endif()

if(LICOM_ENABLE_SECURITY)
  target_sources(licom_core PRIVATE ${LICOM_CORE_SECURITY_SOURCES})
endif()
if(LICOM_ENABLE_TIMING)
  target_sources(licom_core PRIVATE ${LICOM_CORE_TIMING_SOURCES})
endif()
if(LICOM_ENABLE_RPC OR LICOM_ENABLE_PARAM OR LICOM_ENABLE_DIAG OR LICOM_ENABLE_LEASE OR LICOM_ENABLE_OTA)
  target_sources(licom_core PRIVATE ${LICOM_CORE_SIMPLEARGS_SOURCES})
endif()

target_include_directories(licom_core
  PUBLIC  include
  PRIVATE src)
target_compile_features(licom_core PUBLIC cxx_std_17)

target_compile_definitions(licom_core PUBLIC
  LICOM_USE_VOLATILE_STORAGE=$<BOOL:${LICOM_USE_VOLATILE_STORAGE}>
  LICOM_ENABLE_SUITE_CRC32=$<BOOL:${LICOM_ENABLE_SUITE_CRC32}>
  LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY=$<BOOL:${LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY}>
  LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY=$<BOOL:${LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY}>
  LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD=$<BOOL:${LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD}>
  LICOM_ENABLE_SUITE_AES128_GCM_AEAD=$<BOOL:${LICOM_ENABLE_SUITE_AES128_GCM_AEAD}>
  LICOM_ENABLE_TIMING=$<BOOL:${LICOM_ENABLE_TIMING}>
  LICOM_ENABLE_SECURITY=$<BOOL:${LICOM_ENABLE_SECURITY}>
  LICOM_ENABLE_KEY_PERMISSIONS=$<BOOL:${LICOM_ENABLE_KEY_PERMISSIONS}>
  LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE=$<BOOL:${LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE}>
  LICOM_ENABLE_RPC=$<BOOL:${LICOM_ENABLE_RPC}>
  LICOM_ENABLE_PARAM=$<BOOL:${LICOM_ENABLE_PARAM}>
  LICOM_ENABLE_DIAG=$<BOOL:${LICOM_ENABLE_DIAG}>
  LICOM_ENABLE_LEASE=$<BOOL:${LICOM_ENABLE_LEASE}>
  LICOM_ENABLE_OTA=$<BOOL:${LICOM_ENABLE_OTA}>
  LICOM_ENABLE_SUBSCRIBER_TRACKING=$<BOOL:${LICOM_ENABLE_SUBSCRIBER_TRACKING}>
  LICOM_MAX_PEERS=${LICOM_MAX_PEERS}
  LICOM_MAX_SUBSCRIBERS=${LICOM_MAX_SUBSCRIBERS}
  LICOM_MAX_SUBSCRIPTIONS=${LICOM_MAX_SUBSCRIPTIONS}
  LICOM_MAX_PUB_TOPICS=${LICOM_MAX_PUB_TOPICS}
  LICOM_MAX_INFLIGHT=${LICOM_MAX_INFLIGHT}
  LICOM_MAX_MESSAGE=${LICOM_MAX_MESSAGE}
  LICOM_PRIORITY_LEVELS=${LICOM_PRIORITY_LEVELS}
  LICOM_MAX_REQUESTS=${LICOM_MAX_REQUESTS}
  LICOM_MAX_SERVER_CONCURRENCY=${LICOM_MAX_SERVER_CONCURRENCY}
  LICOM_MAX_UPDATE_DEADLINES=${LICOM_MAX_UPDATE_DEADLINES}
  LICOM_MAX_EXTENSIONS_PER_SECTION=${LICOM_MAX_EXTENSIONS_PER_SECTION}
  LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS=${LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS}
  LICOM_MAX_SECURITY_KEY_LENGTH=${LICOM_MAX_SECURITY_KEY_LENGTH}
  LICOM_RX_QUEUE_SLOTS=${LICOM_RX_QUEUE_SLOTS}
  LICOM_RX_EVICT_ON_FULL=$<BOOL:${LICOM_RX_EVICT_ON_FULL}>
  LICOM_RX_REALTIME_RESERVED=${LICOM_RX_REALTIME_RESERVED}
  LICOM_RX_INGEST_LIMIT=${LICOM_RX_INGEST_LIMIT}
  LICOM_RX_DISPATCH_BUDGET=${LICOM_RX_DISPATCH_BUDGET}
  LICOM_SCHED_BURST_LIMIT=${LICOM_SCHED_BURST_LIMIT}
  LICOM_RX_IMMEDIATELY_PROCESS_CONTROL=$<BOOL:${LICOM_RX_IMMEDIATELY_PROCESS_CONTROL}>)

target_link_libraries(licom_core PRIVATE licom::options licom::embedded)
