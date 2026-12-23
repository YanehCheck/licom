#pragma once

#include <cstdint>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "licom/interfaces/clock.hpp"

namespace licom::ports::win {

	/**
	 * @brief Monotonic Windows clock backed by QueryPerformanceCounter.
	 */
	class WinClock final : public interfaces::IClock {
	public:
		WinClock() {
			LARGE_INTEGER freq{};
			QueryPerformanceFrequency(&freq);
			freq_ = static_cast<std::uint64_t>(freq.QuadPart);

			LARGE_INTEGER start{};
			QueryPerformanceCounter(&start);
			start_ = static_cast<std::uint64_t>(start.QuadPart);
		}

		[[nodiscard]] std::uint32_t now_ms() const override {
			if (freq_ == 0u) {
				return 0u;
			}
			const std::uint64_t elapsed = read_ticks() - start_;
			const std::uint64_t ms =
				(elapsed / freq_) * 1000u + ((elapsed % freq_) * 1000u) / freq_;
			return static_cast<std::uint32_t>(ms);
		}

		[[nodiscard]] std::uint32_t now_us() const override {
			if (freq_ == 0u) {
				return 0u;
			}
			const std::uint64_t elapsed = read_ticks() - start_;
			const std::uint64_t us =
				(elapsed / freq_) * 1000000u + ((elapsed % freq_) * 1000000u) / freq_;
			return static_cast<std::uint32_t>(us);
		}

	private:
		static std::uint64_t read_ticks() {
			LARGE_INTEGER counter{};
			QueryPerformanceCounter(&counter);
			return static_cast<std::uint64_t>(counter.QuadPart);
		}

		std::uint64_t freq_ = 0u;
		std::uint64_t start_ = 0u;
	};

} // namespace licom::ports::win
