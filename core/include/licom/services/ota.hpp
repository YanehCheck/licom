#pragma once

#if LICOM_ENABLE_OTA

#include <cstddef>
#include <cstdint>

#include "licom/interfaces/ota_storage.hpp"

namespace licom::services {

	/** @brief Official OTA (srv=5) endpoint identifiers (spec §9.5). */
	inline constexpr std::uint16_t kOtaBeginEndpointId = 0x0000u;
	inline constexpr std::uint16_t kOtaChunkEndpointId = 0x0001u;
	inline constexpr std::uint16_t kOtaVerifyEndpointId = 0x0002u;
	inline constexpr std::uint16_t kOtaAbortEndpointId = 0x0003u;

	/** @brief Default extended client request timeout for OTA operations (ms). */
	inline constexpr std::uint32_t kDefaultOtaRequestTimeoutMs = 10000u;

	/** @brief Maximum digest byte length retained for an active OTA session. */
	inline constexpr std::size_t kOtaMaxDigestSize = 64u;

	/** @brief Result returned by OTA BEGIN (0x0000). */
	struct OtaBeginResult {
		std::uint16_t session_id = 0u;
		std::uint16_t accepted_max_chunk = 0u;
	};

	/** @brief Configuration for the built-in OTA (srv=5) service. */
	struct OtaConfig {
		interfaces::IOtaStorage* storage = nullptr; ///< Staging backend; if null, BEGIN fails.
		std::uint16_t max_chunk_size = 0u;          ///< Optional cap (0 = bounded only by link/storage).
		std::uint32_t session_timeout_ms = 30000u;  ///< Inactivity timeout in ms (0 = no timeout).
	};

} // namespace licom::services

#endif // LICOM_ENABLE_OTA

