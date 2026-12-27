#pragma once

#include <cstdint>
#include <limits>
#include <type_traits>

#if LICOM_ENABLE_SECURITY

namespace licom::state {

	/** @brief Result of checking a sequence number against a 32-entry sliding window. */
	enum class WindowResult : std::uint8_t {
		Newer,      // Strictly ahead of current max_seq.
		OutOfOrder, // Within the last 31 values and not yet seen.
		Duplicate,  // Already seen (equals max_seq or bit is set).
		TooOld,     // Falls behind the 32-entry window (d <= -32).
	};

	/**
	 * @brief Fixed 32-entry sliding window for duplicate suppression abd replay protection.
	 * @tparam SeqT Unsigned integer or WrapSequence-like type exposing raw() returning
	 *              an unsigned integer (uint16_t or uint32_t).
	 * Usage: call check(seq) first; only call accept(seq) after the message is validated
	 * (e.g., after AEAD tag verification).
	 */
	template <typename SeqT> class ReplayWindow {
		using RawT = std::decay_t<decltype(std::declval<SeqT>().raw())>;
		using SignedT = std::make_signed_t<RawT>;

		static_assert(std::is_unsigned_v<RawT>, "ReplayWindow underlying type must be unsigned");

	public:
		inline static constexpr std::size_t kWidth = 32u;

		constexpr ReplayWindow() = default;

		/** @brief Resets the window to an empty state (e.g., on peer restart / new epoch). */
		constexpr void reset() {
			initialized_ = false;
			max_seq_ = RawT{ 0 };
			bitmap_ = 0u;
		}

		[[nodiscard]] constexpr bool initialized() const {
			return initialized_;
		}
		[[nodiscard]] constexpr RawT max_seq() const {
			return max_seq_;
		}

		/** @brief Checks @p seq without mutating the window. */
		[[nodiscard]] constexpr WindowResult check(SeqT seq) const {
			const RawT s = seq.raw();
			if (!initialized_) {
				return WindowResult::Newer;
			}

			// Modular signed difference (Section 4.2): casts back explicitly to avoid promotion.
			const auto diff = static_cast<SignedT>(static_cast<RawT>(s - max_seq_));

			if (diff > 0) {
				return WindowResult::Newer;
			}
			if (diff == 0) {
				return WindowResult::Duplicate;
			}

			// diff < 0: compute distance behind max_seq in unsigned arithmetic.
			const auto behind = static_cast<RawT>(max_seq_ - s);
			if (behind >= kWidth) {
				return WindowResult::TooOld;
			}

			const std::uint32_t bit = 1u << static_cast<std::uint32_t>(behind);
			return (bitmap_ & bit) != 0u ? WindowResult::Duplicate : WindowResult::OutOfOrder;
		}

		/**
		 * @brief Records @p seq as accepted and advances the window if needed.
		 * @return The WindowResult classification before updating.
		 */
		constexpr WindowResult accept(SeqT seq) {
			const RawT s = seq.raw();
			if (!initialized_) {
				initialized_ = true;
				max_seq_ = s;
				bitmap_ = 1u; // bit 0 represents max_seq_ itself
				return WindowResult::Newer;
			}

			const WindowResult res = check(seq);
			if (res == WindowResult::Newer) {
				const auto shift = static_cast<RawT>(s - max_seq_);
				if (shift >= kWidth) {
					bitmap_ = 1u;
				}
				else {
					bitmap_ = (bitmap_ << static_cast<std::uint32_t>(shift)) | 1u;
				}
				max_seq_ = s;
			}
			else if (res == WindowResult::OutOfOrder) {
				const auto behind = static_cast<RawT>(max_seq_ - s);
				bitmap_ |= (1u << static_cast<std::uint32_t>(behind));
			}
			return res;
		}

	private:
		bool initialized_ = false;
		RawT max_seq_ = RawT{ 0 };
		std::uint32_t bitmap_ = 0u;
	};

} // namespace licom::core

#endif // LICOM_ENABLE_SECURITY
