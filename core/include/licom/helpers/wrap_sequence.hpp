#pragma once
#include <cstdint>
#include <type_traits>

namespace licom::helpers {
	/**
	 * @brief Serial-number / wraparound-comparable numeric wrapper.
	 */
	template <typename T, typename Tag> class WrapSequence final {
		static_assert(std::is_unsigned_v<T>, "WrapSequence requires an unsigned integer type");

	public:
		using value_type = T;
		using tag_type = Tag;

		inline static constexpr T kHalfRange = static_cast<T>(T{ 1 } << (sizeof(T) * 8u - 1u));

		constexpr WrapSequence() = default;
		constexpr explicit WrapSequence(T raw) : value_(raw) {}

		constexpr T raw() const {
			return value_;
		}

		constexpr WrapSequence next() const {
			return WrapSequence{ static_cast<T>(value_ + T{ 1 }) };
		}

		friend constexpr bool operator==(WrapSequence a, WrapSequence b) {
			return a.value_ == b.value_;
		}

		friend constexpr bool operator!=(WrapSequence a, WrapSequence b) {
			return a.value_ != b.value_;
		}

		friend constexpr bool operator<(WrapSequence a, WrapSequence b) {
			const T diff = static_cast<T>(b.value_ - a.value_);
			return diff != T{ 0 } && (diff & kHalfRange) == T{ 0 };
		}

		friend constexpr bool operator<=(WrapSequence a, WrapSequence b) {
			return a == b || a < b;
		}

		friend constexpr bool operator>(WrapSequence a, WrapSequence b) {
			return b < a;
		}

		friend constexpr bool operator>=(WrapSequence a, WrapSequence b) {
			return a == b || b < a;
		}

	private:
		T value_ = 0;
	};
} // namespace licom::helpers
