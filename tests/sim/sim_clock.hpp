#pragma once

#include <cstdint>

#include "licom/interfaces/clock.hpp"

namespace licom::sim {

	/**
	 * @brief Deterministic fake clock with manual advance and 32-bit wrap support.
	 */
	class SimClock final : public interfaces::IClock {
	public:
		explicit SimClock(std::uint32_t initial_ms = 0u)
			: now_ms_(initial_ms),
			  now_us_(static_cast<std::uint32_t>(static_cast<std::uint64_t>(initial_ms) * 1000ULL)) {}

		[[nodiscard]] std::uint32_t now_ms() const override {
			return now_ms_;
		}

		[[nodiscard]] std::uint32_t now_us() const override {
			return now_us_;
		}

		void set_ms(std::uint32_t ms) {
			now_ms_ = ms;
			now_us_ = static_cast<std::uint32_t>(static_cast<std::uint64_t>(ms) * 1000ULL);
			sub_ms_us_ = 0u;
		}

		void set_us(std::uint32_t us) {
			now_us_ = us;
			now_ms_ = us / 1000u;
			sub_ms_us_ = us % 1000u;
		}

		void advance_ms(std::uint32_t delta_ms) {
			now_ms_ += delta_ms;
			now_us_ += static_cast<std::uint32_t>(static_cast<std::uint64_t>(delta_ms) * 1000ULL);
		}

		void advance_us(std::uint32_t delta_us) {
			now_us_ += delta_us;
			const std::uint64_t total_sub = static_cast<std::uint64_t>(sub_ms_us_) + delta_us;
			now_ms_ += static_cast<std::uint32_t>(total_sub / 1000ULL);
			sub_ms_us_ = static_cast<std::uint32_t>(total_sub % 1000ULL);
		}

	private:
		std::uint32_t now_ms_ = 0u;
		std::uint32_t now_us_ = 0u;
		std::uint32_t sub_ms_us_ = 0u;
	};

} // namespace licom::sim

