#pragma once
#include <cstdint>
#include "licom/config.hpp"

namespace licom::types {

	/**
	 * @brief Message priority, 3 bits on the wire.
	 * @details Higher value results in priority processing and lower drop probability. Realtime messages are never delayed.
	 */
	struct Priority final {
		/**
		 * @brief Constructs priority from raw bits.
		 * @details Input is masked to the 3-bit wire range [0..7].
		 */
		constexpr explicit Priority(std::uint8_t bits) : bits_(bits & 0x07u) {}

		/**
		 * @brief Creates a priority value from raw wire bits.
		 */
		static constexpr Priority from_bits(std::uint8_t bits) {
			return Priority(bits);
		}

		/** @brief Lowest priority level (0). */
		static constexpr Priority lowest() { return from_bits(0); }
		/** @brief Low priority level (1). */
		static constexpr Priority low() { return from_bits(1); }
		/** @brief Lower-than-normal priority level (2). */
		static constexpr Priority lower() { return from_bits(2); }
		/** @brief Normal/default on-wire priority level (3). */
		static constexpr Priority normal() { return from_bits(3); }
		/** @brief Higher-than-normal priority level (4). */
		static constexpr Priority higher() { return from_bits(4); }
		/** @brief High priority level (5). */
		static constexpr Priority high() { return from_bits(5); }
		/** @brief Highest non-realtime priority level (6). */
		static constexpr Priority highest() { return from_bits(6); }
		/** @brief Realtime priority level (7). */
		static constexpr Priority realtime() { return from_bits(7); }

		/**
		 * @brief Returns the default message priority.
		 */
		static constexpr Priority default_value() {
			return normal();
		}

		/**
		 * @brief Returns this priority as 3-bit wire value.
		 */
		constexpr std::uint8_t raw() const {
			return bits_;
		}

		/**
		 * @brief Returns active priority-bit mask for supported level count.
		 * @param levels Supported levels: 1, 2, 4, or 8.
		 */
		static constexpr unsigned level_mask(unsigned levels) {
			switch (levels) {
				case 2:
					return 0x88u;
				case 4:
					return 0xAAu;
				case 8:
					return 0xFFu;
				default:
					return 0x08u;
			}
		}

		/**
		 * @brief Maps this priority to the effective configured priority.
		 * @param levels Supported levels: 1, 2, 4, or 8.
		 */
		constexpr Priority effective(unsigned levels) const {
			const unsigned mask = level_mask(levels);

			for (unsigned v = bits_;; --v) {
				if (((mask >> v) & 1u) != 0)
					return Priority::from_bits(static_cast<std::uint8_t>(v));
				if (v == 0)
					break;
			}
			for (unsigned v = 0; v < 8; ++v) {
				if (((mask >> v) & 1u) != 0)
					return Priority::from_bits(static_cast<std::uint8_t>(v));
			}
			return Priority::normal(); // unreachable: the mask is never empty
		}

		/**
		 * @brief Returns zero-based local queue index for this priority.
		 * @param levels Supported levels: 1, 2, 4, or 8.
		 */
		constexpr unsigned local_index(unsigned levels) const {
			const unsigned mask = level_mask(levels);
			const unsigned effective_bits = effective(levels).raw();

			unsigned index = 0;
			for (unsigned v = 0; v < effective_bits; ++v)
				index += (mask >> v) & 1u;
			return index;
		}

		/**
		 * @brief Encodes priority level count to wire plvl value.
		 */
		static constexpr std::uint8_t plvl_from_levels(unsigned levels) {
			switch (levels) {
				case 2:
					return 1;
				case 4:
					return 2;
				case 8:
					return 3;
				default:
					return 0;
			}
		}

		/**
		 * @brief Decodes wire plvl value to number of levels.
		 */
		static constexpr unsigned levels_from_plvl(std::uint8_t plvl) {
			return 1u << (plvl & 0x03u);
		}

		/**
		 * @brief Maps this priority to effective priority using configured build-time level count.
		 */
		constexpr Priority effective() const {
			return effective(config::kPriorityLevels);
		}

		/**
		 * @brief Returns local queue index using configured build-time level count.
		 */
		constexpr unsigned local_index() const {
			return local_index(config::kPriorityLevels);
		}

		/**
		 * @brief Returns local node plvl value for configured level count.
		 */
		static constexpr std::uint8_t own_plvl() {
			return plvl_from_levels(config::kPriorityLevels);
		}

		friend constexpr bool operator==(Priority a, Priority b) {
			return a.bits_ == b.bits_;
		}

		friend constexpr bool operator!=(Priority a, Priority b) {
			return !(a == b);
		}

	private:
		std::uint8_t bits_;
	};


}  // namespace licom::types
