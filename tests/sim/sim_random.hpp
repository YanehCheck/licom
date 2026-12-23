#pragma once

#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/interfaces/random.hpp"
#include "licom/status.hpp"

namespace licom::sim {

	/**
	 * @brief Deterministic PRNG (xorshift64*) implementing IRandom.
	 */
	class SimRandom final : public interfaces::IRandom {
	public:
		explicit SimRandom(std::uint64_t seed = 0x123456789ABCDEF0ULL)
			: state_(seed == 0ULL ? 0x9E3779B97F4A7C15ULL : seed) {}

		void seed(std::uint64_t s) {
			state_ = (s == 0ULL) ? 0x9E3779B97F4A7C15ULL : s;
		}

		void set_status(Status s) {
			forced_status_ = s;
		}

		[[nodiscard]] std::uint64_t next_u64() {
			std::uint64_t x = state_;
			x ^= x >> 12;
			x ^= x << 25;
			x ^= x >> 27;
			state_ = x;
			return x * 0x2545F4914F6CDD1DULL;
		}

		[[nodiscard]] std::uint32_t next_u32() {
			return static_cast<std::uint32_t>(next_u64() >> 32);
		}

		/** @brief Uniform integer in [0, 1) as double for probability checks. */
		[[nodiscard]] double next_unit() {
			return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
		}

		[[nodiscard]] Status fill(helpers::Span<std::uint8_t> out) override {
			if (forced_status_ != Status::Ok) {
				return forced_status_;
			}
			std::size_t i = 0u;
			while (i < out.size()) {
				std::uint64_t r = next_u64();
				for (std::size_t b = 0u; b < 8u && i < out.size(); ++b, ++i) {
					out[i] = static_cast<std::uint8_t>(r & 0xFFu);
					r >>= 8;
				}
			}
			return Status::Ok;
		}

	private:
		std::uint64_t state_;
		Status forced_status_ = Status::Ok;
	};

} // namespace licom::sim

