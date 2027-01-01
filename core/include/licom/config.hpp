#pragma once

#include <cstddef>
#include <cstdint>

// Build configuration. CMake (or ESP-IDF's build) defines these as PUBLIC compile
// definitions; the defaults below apply when nothing is defined.

#define LICOM_VERSION_MAJOR 1
#define LICOM_VERSION_MINOR 0
#define LICOM_VERSION_PATCH 0

#define LICOM_LIBRARY_VERSION_MAJOR LICOM_VERSION_MAJOR
#define LICOM_LIBRARY_VERSION_MINOR 0
#define LICOM_LIBRARY_VERSION_PATCH 0

// ---- Volatile storage ----------------------------------------

#ifndef LICOM_USE_VOLATILE_STORAGE
#define LICOM_USE_VOLATILE_STORAGE 0
#endif

// ---- Security Suite selection --------------------------------

#ifndef LICOM_ENABLE_SUITE_CRC32
#define LICOM_ENABLE_SUITE_CRC32 1
#endif
#ifndef LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY
#define LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY 1
#endif
#ifndef LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY
#define LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY 1
#endif
#ifndef LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD
#define LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD 1
#endif
#ifndef LICOM_ENABLE_SUITE_AES128_GCM_AEAD
#define LICOM_ENABLE_SUITE_AES128_GCM_AEAD 1
#endif

// ---- Feature switches ----------------------------------------

#ifndef LICOM_ENABLE_SUBSCRIBER_TRACKING
#define LICOM_ENABLE_SUBSCRIBER_TRACKING 1
#endif
#ifndef LICOM_ENABLE_TIMING
#define LICOM_ENABLE_TIMING 1
#endif
#ifndef LICOM_ENABLE_SECURITY
#define LICOM_ENABLE_SECURITY 1
#endif
#ifndef LICOM_ENABLE_KEY_PERMISSIONS
#define LICOM_ENABLE_KEY_PERMISSIONS LICOM_ENABLE_SECURITY
#endif
#ifndef LICOM_ENABLE_RPC
#define LICOM_ENABLE_RPC 1
#endif
#ifndef LICOM_ENABLE_PARAM
#define LICOM_ENABLE_PARAM 1
#endif
#ifndef LICOM_ENABLE_DIAG
#define LICOM_ENABLE_DIAG 1
#endif
#ifndef LICOM_ENABLE_LEASE
#define LICOM_ENABLE_LEASE 1
#endif
#ifndef LICOM_ENABLE_OTA
#define LICOM_ENABLE_OTA 1
#endif

// ---- Static capacities and values --------------------------------------------
#ifndef LICOM_MAX_PEERS
#define LICOM_MAX_PEERS 16
#endif
#ifndef LICOM_MAX_SUBSCRIBERS
#define LICOM_MAX_SUBSCRIBERS 8
#endif
#ifndef LICOM_MAX_INFLIGHT
#define LICOM_MAX_INFLIGHT 8
#endif
#ifndef LICOM_MAX_MESSAGE
#define LICOM_MAX_MESSAGE 1472
#endif
#ifndef LICOM_PRIORITY_LEVELS
#define LICOM_PRIORITY_LEVELS 8
#endif
#ifndef LICOM_MAX_SUBSCRIPTIONS
#define LICOM_MAX_SUBSCRIPTIONS 8
#endif
#ifndef LICOM_MAX_PUB_TOPICS
#define LICOM_MAX_PUB_TOPICS 8
#endif
#ifndef LICOM_MAX_REQUESTS
#define LICOM_MAX_REQUESTS 8
#endif
#ifndef LICOM_MAX_SERVER_CONCURRENCY
#define LICOM_MAX_SERVER_CONCURRENCY 4
#endif
#ifndef LICOM_MAX_UPDATE_DEADLINES
#define LICOM_MAX_UPDATE_DEADLINES 8
#endif
#ifndef LICOM_MAX_EXTENSIONS_PER_SECTION
#define LICOM_MAX_EXTENSIONS_PER_SECTION 4
#endif
#ifndef LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS
#define LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS 0
#endif
#ifndef LICOM_MAX_SECURITY_KEY_LENGTH
#define LICOM_MAX_SECURITY_KEY_LENGTH 32
#endif
#ifndef LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
#define LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE 1
#endif

// ---- RX priority queue ----------------------------

#ifndef LICOM_RX_QUEUE_SLOTS
#if LICOM_PRIORITY_LEVELS > 1
#define LICOM_RX_QUEUE_SLOTS 8
#else
#define LICOM_RX_QUEUE_SLOTS 0
#endif
#endif
// 0: stop receiving while the queue is full. 1: keep receiving and drop by priority.
#ifndef LICOM_RX_EVICT_ON_FULL
#define LICOM_RX_EVICT_ON_FULL 0
#endif
// Slots only REALTIME may use. Ignored unless LICOM_RX_EVICT_ON_FULL is 1.
#ifndef LICOM_RX_REALTIME_RESERVED
#if LICOM_RX_QUEUE_SLOTS > 1
#define LICOM_RX_REALTIME_RESERVED 1
#else
#define LICOM_RX_REALTIME_RESERVED 0
#endif
#endif
// Maximum datagrams read between two dispatches.
#ifndef LICOM_RX_INGEST_LIMIT
#define LICOM_RX_INGEST_LIMIT 16
#endif
// Maximum non-REALTIME queued messages dispatched per poll(); 0 = drain all.
#ifndef LICOM_RX_DISPATCH_BUDGET
#define LICOM_RX_DISPATCH_BUDGET 0
#endif
// Starvation prevention; 0 = strict priority.
#ifndef LICOM_SCHED_BURST_LIMIT
#define LICOM_SCHED_BURST_LIMIT 0
#endif
// Handle ACK/SOLICITATION/ADVERTISEMENT-only messages on reception, without queuing.
#ifndef LICOM_RX_IMMEDIATELY_PROCESS_CONTROL
#define LICOM_RX_IMMEDIATELY_PROCESS_CONTROL 1
#endif

namespace licom::config {

	// ---- Typed constants --------------------------------------------------------

	inline constexpr std::uint8_t kProtocolVersionMajor = LICOM_VERSION_MAJOR;
	inline constexpr std::uint8_t kProtocolVersionMinor = LICOM_VERSION_MINOR;
	inline constexpr std::uint8_t kProtocolVersionPatch = LICOM_VERSION_PATCH;

	inline constexpr std::uint32_t kLibraryVersionMajor = LICOM_LIBRARY_VERSION_MAJOR;
	inline constexpr std::uint32_t kLibraryVersionMinor = LICOM_LIBRARY_VERSION_MINOR;
	inline constexpr std::uint32_t kLibraryVersionPatch = LICOM_LIBRARY_VERSION_PATCH;

	inline constexpr std::size_t kMaxPeers = LICOM_MAX_PEERS;
	inline constexpr std::size_t kMaxSubscribers = LICOM_MAX_SUBSCRIBERS;
	inline constexpr std::size_t kMaxInflight = LICOM_MAX_INFLIGHT;
	inline constexpr std::size_t kMaxMessageSize = LICOM_MAX_MESSAGE < 64 ? 0 : LICOM_MAX_MESSAGE;
	inline constexpr std::size_t kMaxSubscriptions = LICOM_MAX_SUBSCRIPTIONS;
	inline constexpr std::size_t kMaxPubTopics = LICOM_MAX_PUB_TOPICS;
	inline constexpr std::size_t kMaxRequests = LICOM_MAX_REQUESTS;
	inline constexpr std::size_t kMaxServerConcurrency = LICOM_MAX_SERVER_CONCURRENCY;
	inline constexpr std::size_t kMaxUpdateDeadlines = LICOM_MAX_UPDATE_DEADLINES;
	inline constexpr std::size_t kMaxExtensionsPerSection = LICOM_MAX_EXTENSIONS_PER_SECTION;
	inline constexpr std::size_t kMaxDynamicSecurityKeys =
		LICOM_MAX_STATIC_KEYSTORE_DYNAMIC_SECURITY_KEYS;
	inline constexpr std::size_t kMaxSecurityKeyLength = LICOM_MAX_SECURITY_KEY_LENGTH;

	inline constexpr std::size_t kRxQueueSlots = LICOM_RX_QUEUE_SLOTS;
	inline constexpr bool kRxEvictOnFull = LICOM_RX_EVICT_ON_FULL != 0;
	inline constexpr std::size_t kRxRealtimeReserved = LICOM_RX_REALTIME_RESERVED;
	inline constexpr unsigned kRxIngestLimit = LICOM_RX_INGEST_LIMIT;
	inline constexpr std::size_t kRxDispatchBudget = LICOM_RX_DISPATCH_BUDGET;
	inline constexpr unsigned kSchedBurstLimit = LICOM_SCHED_BURST_LIMIT;
	inline constexpr bool kRxImmediateControl = LICOM_RX_IMMEDIATELY_PROCESS_CONTROL != 0;

	inline constexpr bool kVolatileStorage = LICOM_USE_VOLATILE_STORAGE != 0;

	inline constexpr bool kSubscriberTracking = LICOM_ENABLE_SUBSCRIBER_TRACKING != 0;
	inline constexpr bool kTiming = LICOM_ENABLE_TIMING != 0;
	inline constexpr bool kSecurity = LICOM_ENABLE_SECURITY != 0;
	inline constexpr bool kKeyPermissions = kSecurity && (LICOM_ENABLE_KEY_PERMISSIONS != 0);
	inline constexpr bool kRpc = LICOM_ENABLE_RPC != 0;
	inline constexpr bool kParam = LICOM_ENABLE_PARAM != 0;
	inline constexpr bool kDiag = LICOM_ENABLE_DIAG != 0;
	inline constexpr bool kLease = LICOM_ENABLE_LEASE != 0;
	inline constexpr bool kOta = LICOM_ENABLE_OTA != 0;
	inline constexpr bool kIncludeDefaultStaticKeyStore = LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE;
	inline constexpr unsigned kPriorityLevels = LICOM_PRIORITY_LEVELS;

	inline constexpr bool kSuiteCrc32 = LICOM_ENABLE_SUITE_CRC32 != 0;
	inline constexpr bool kSuiteChaCha20Poly1305AuthOnly =
		LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY != 0;
	inline constexpr bool kSuiteAes128GmacAuthOnly = LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY != 0;
	inline constexpr bool kSuiteChaCha20Poly1305Aead =
		LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD != 0;
	inline constexpr bool kSuiteAes128GcmAead = LICOM_ENABLE_SUITE_AES128_GCM_AEAD != 0;

	// ---- Protocol constants -----------------------------------------------------

	/** @brief Protocol minimum message size in bytes. */
	inline constexpr std::size_t kMinMessageSize = 64u;
	/** @brief Raw broadcast/special node value. */
	inline constexpr std::uint16_t kNodeIdBroadcastRaw = 0xFFFFu;
	/** @brief Lowest value in the recommended static range. */
	inline constexpr std::uint16_t kNodeIdStaticRangeMinRaw = 0x0000u;
	/** @brief Highest value in the recommended static range. */
	inline constexpr std::uint16_t kNodeIdStaticRangeMaxRaw = 0xAFFFu;
	/** @brief Lowest value in the recommended dynamic range. */
	inline constexpr std::uint16_t kNodeIdDynamicRangeMinRaw = 0xB000u;
	/** @brief Highest value in the recommended dynamic range. */
	inline constexpr std::uint16_t kNodeIdDynamicRangeMaxRaw = 0xFFFEu;
	/** @brief Maximum number of bytes in a hardware identifier. */
	inline constexpr std::size_t kMaxHwIdSize = 16u;

	// ---- Assertion checks -------------------------------------------------------

	static_assert(kMaxMessageSize >= kMinMessageSize, "LICOM_MAX_MESSAGE below protocol minimum");
	static_assert(kMaxMessageSize <= 65535, "LICOM_MAX_MESSAGE exceeds u16 length fields");
	static_assert(kMaxPeers >= 1 && kMaxPeers <= 65534, "LICOM_MAX_PEERS out of range");
	static_assert(kMaxInflight >= 1 && kMaxInflight <= 255, "LICOM_MAX_INFLIGHT out of range");
	static_assert(kPriorityLevels == 1 || kPriorityLevels == 2 || kPriorityLevels == 4 ||
	                  kPriorityLevels == 8,
	              "LICOM_PRIORITY_LEVELS must be 1, 2, 4 or 8");
	static_assert(!kSecurity || kSuiteCrc32 || kSuiteChaCha20Poly1305AuthOnly ||
	                  kSuiteAes128GmacAuthOnly || kSuiteChaCha20Poly1305Aead || kSuiteAes128GcmAead,
	              "LICOM_ENABLE_SECURITY is enabled, but no security suite is enabled");

	static_assert(kMaxRequests >= 1 && kMaxRequests <= 255, "LICOM_MAX_REQUESTS out of range");
	static_assert(kMaxServerConcurrency >= 1 && kMaxServerConcurrency <= 255,
	              "LICOM_MAX_SERVER_CONCURRENCY out of range");
	static_assert(kRxQueueSlots <= 255, "LICOM_RX_QUEUE_SLOTS out of range");
	static_assert(kRxQueueSlots == 0 || kRxRealtimeReserved < kRxQueueSlots,
	              "LICOM_RX_REALTIME_RESERVED must leave an unreserved slot");
	static_assert(kRxIngestLimit >= 1, "LICOM_RX_INGEST_LIMIT must be at least 1");
	static_assert(!kKeyPermissions || kSecurity,
	              "LICOM_ENABLE_KEY_PERMISSIONS requires LICOM_ENABLE_SECURITY");
} // namespace licom::config
