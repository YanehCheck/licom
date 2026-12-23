#pragma once

#include <cstdint>

namespace licom::interfaces {

	/**
	 * @brief Monotonic clock interface.
	 * @details Unsigned 32-bit wrap-around is expected and handled with modular arithmetic.
	 */
	class IClock {
	public:
		virtual ~IClock() = default;

		/** @brief Returns monotonic time in milliseconds. */
		[[nodiscard]] virtual std::uint32_t now_ms() const = 0;

		/** @brief Returns monotonic time in microseconds (for TIMING sections with U=0). */
		[[nodiscard]] virtual std::uint32_t now_us() const = 0;
	};

} // namespace licom::interfaces
