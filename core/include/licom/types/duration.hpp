#pragma once

#include <cstdint>

namespace licom::types {

	/** @brief A TIMING time/duration in its wire representation (value plus `U` unit bit). */
	struct Duration {
		std::uint32_t value = 0u;
		bool in_seconds = false; // false = microseconds

		[[nodiscard]] static constexpr Duration microseconds(std::uint32_t us) noexcept {
			return Duration{ us, false };
		}
		/** @brief Uses microseconds when they fit, otherwise whole seconds (rounded up). */
		[[nodiscard]] static constexpr Duration milliseconds(std::uint32_t ms) noexcept {
			return ms <= 0xFFFFFFFFu / 1000u ? Duration{ ms * 1000u, false }
			                                 : Duration{ ms / 1000u + (ms % 1000u != 0u), true };
		}
		[[nodiscard]] static constexpr Duration seconds(std::uint32_t s) noexcept {
			return Duration{ s, true };
		}

		[[nodiscard]] constexpr std::uint64_t to_us() const noexcept {
			return in_seconds ? static_cast<std::uint64_t>(value) * 1000000u : value;
		}
	};

} // namespace licom::types
