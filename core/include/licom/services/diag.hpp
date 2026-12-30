#pragma once

#if LICOM_ENABLE_DIAG

#include <cstdint>

namespace licom::services {

	/** @brief Official DIAG (srv=3) endpoint identifiers. */
	inline constexpr std::uint16_t kDiagEchoEndpointId = 0x0000u;
	inline constexpr std::uint16_t kDiagStatusEndpointId = 0x0001u;
	inline constexpr std::uint16_t kDiagCountersEndpointId = 0x0002u;
	inline constexpr std::uint16_t kDiagVersionEndpointId = 0x0003u;
	inline constexpr std::uint16_t kDiagResetEndpointId = 0x0004u;

	/** @brief Magic token required by DIAG RESET (ASCII "REST"). */
	inline constexpr std::uint32_t kDiagResetMagic = 0x52455354u;

	/**
	 * @brief Operational health state code reported by DIAG STATUS.
	 * @details 0x00..0x05 are standard codes, 0x06..0x7F reserved, 0x80..0xFF application-specific.
	 */
	struct HealthState {
		std::uint8_t value = 0x00u;

		constexpr HealthState() = default;
		constexpr explicit HealthState(std::uint8_t v) noexcept : value(v) {}

		[[nodiscard]] constexpr std::uint8_t raw() const noexcept {
			return value;
		}
		[[nodiscard]] constexpr bool is_reserved() const noexcept {
			return value >= 0x06u && value <= 0x7Fu;
		}
		[[nodiscard]] constexpr bool is_application_defined() const noexcept {
			return value >= 0x80u;
		}

		[[nodiscard]] static constexpr HealthState boot() noexcept {
			return HealthState(0x00u);
		}
		[[nodiscard]] static constexpr HealthState ok() noexcept {
			return HealthState(0x01u);
		}
		[[nodiscard]] static constexpr HealthState degraded() noexcept {
			return HealthState(0x02u);
		}
		[[nodiscard]] static constexpr HealthState fault() noexcept {
			return HealthState(0x03u);
		}
		[[nodiscard]] static constexpr HealthState estop() noexcept {
			return HealthState(0x04u);
		}
		[[nodiscard]] static constexpr HealthState maintenance() noexcept {
			return HealthState(0x05u);
		}

		[[nodiscard]] friend constexpr bool operator==(HealthState a, HealthState b) noexcept {
			return a.value == b.value;
		}
		[[nodiscard]] friend constexpr bool operator!=(HealthState a, HealthState b) noexcept {
			return a.value != b.value;
		}
	};

	/** @brief Payload returned by DIAG STATUS (0x0001). */
	struct DiagStatus {
		std::uint32_t uptime_ms = 0u;
		HealthState health = HealthState::boot();
		std::uint16_t active_peers = 0u;
	};

	/** @brief Cumulative link statistics returned by DIAG COUNTERS (0x0002). */
	struct DiagCounters {
		std::uint32_t tx_messages = 0u;
		std::uint32_t rx_messages = 0u;
		std::uint32_t tx_failed = 0u;
		std::uint32_t retransmissions = 0u;
		std::uint32_t duplicates_suppressed = 0u;
		std::uint32_t rx_dropped_invalid = 0u;
		std::uint32_t request_timeouts = 0u;
		std::uint32_t nacks_sent = 0u;
		std::uint32_t nacks_received = 0u;
		std::uint32_t resource_drops = 0u;
	};

	/** @brief Payload returned by DIAG VERSION (0x0003). */
	struct DiagVersion {
		std::uint8_t protocol_major = 0u;
		std::uint8_t protocol_minor = 0u;
		std::uint32_t firmware_version = 0u;
		std::uint32_t build_hash = 0u;
	};

	/** @brief Optional callback returning the node's current health state. */
	using DiagHealthCallback = HealthState (*)(void* user_ctx);

	/** @brief Optional callback invoked after DIAG RESET sends RESPONSE(OK). */
	using DiagResetCallback = void (*)(void* user_ctx);

	/** @brief Configuration for the built-in DIAG (srv=3) service. */
	struct DiagConfig {
		std::uint32_t firmware_version = 0u;
		std::uint32_t build_hash = 0u;
		DiagHealthCallback health_cb = nullptr; ///< Defaults to HealthState::ok() if null.
		DiagResetCallback reset_cb = nullptr;   ///< If null, RESET replies NACK(UNSUPPORTED).
		void* user_ctx = nullptr;
	};

} // namespace licom::services

#endif // LICOM_ENABLE_DIAG
