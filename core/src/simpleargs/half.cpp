#include "licom/simpleargs/type.hpp"

#include <cstring>

namespace licom::simpleargs {

	float Half::to_float() const {
		const std::uint16_t in = bits();
		const std::uint32_t sign = static_cast<std::uint32_t>(in & 0x8000u) << 16;
		const std::uint32_t exp = (in >> 10) & 0x1Fu;
		std::uint32_t frac = in & 0x03FFu;

		std::uint32_t out_bits = 0;
		if (exp == 0) {
			if (frac == 0) {
				out_bits = sign;
			}
			else {
				// IEEE 754 binary16 subnormal: value is (-1)^sign * 2^-14 * (frac / 2^10).
				int e = -14;
				while ((frac & 0x0400u) == 0) {
					frac <<= 1;
					--e;
				}
				frac &= 0x03FFu;
				out_bits = sign | (static_cast<std::uint32_t>(e + 127) << 23) | (frac << 13);
			}
		}
		else if (exp == 0x1Fu) {
			// Inf (frac == 0) or quiet NaN (frac != 0, preserve non-zero payload).
			out_bits = sign | 0x7F800000u | (frac << 13);
			if (frac != 0) {
				out_bits |= 0x00400000u;
			}
		}
		else {
			// Normal value: rebias exponent from bias 15 to bias 127 (+112).
			out_bits = sign | ((exp + 112u) << 23) | (frac << 13);
		}

		float out = 0.0f;
		std::memcpy(&out, &out_bits, sizeof(out));
		return out;
	}

	Half Half::from_float(float value) {
		std::uint32_t bits = 0;
		std::memcpy(&bits, &value, sizeof(bits));

		const std::uint16_t sign = static_cast<std::uint16_t>((bits >> 16) & 0x8000u);
		const std::uint32_t exp = (bits >> 23) & 0xFFu;
		const std::uint32_t frac = bits & 0x007FFFFFu;

		if (exp == 0xFFu) {
			if (frac == 0) {
				return from_bits(static_cast<std::uint16_t>(sign | 0x7C00u));
			}
			// Preserve NaN payload and ensure quiet bit (0x0200) is set so it stays NaN.
			std::uint16_t payload = static_cast<std::uint16_t>(frac >> 13);
			if (payload == 0) {
				payload = 1;
			}
			return from_bits(static_cast<std::uint16_t>(sign | 0x7C00u | payload | 0x0200u));
		}

		// Overflow above max binary16 (65504) -> +/-Inf (0x7C00).
		const int unbiased = static_cast<int>(exp) - 127;
		if (unbiased > 15) {
			return from_bits(static_cast<std::uint16_t>(sign | 0x7C00u));
		}

		// Round-to-nearest, ties-to-even for normal binary16 range [-14..15].
		if (unbiased >= -14) {
			std::uint32_t half_exp = static_cast<std::uint32_t>(unbiased + 15);
			std::uint32_t mant = frac + 0x00000FFFu + ((frac >> 13) & 1u);
			if (mant & 0x00800000u) {
				mant = 0;
				++half_exp;
			}
			if (half_exp >= 31) {
				return from_bits(static_cast<std::uint16_t>(sign | 0x7C00u));
			}
			return from_bits(static_cast<std::uint16_t>(sign | (half_exp << 10) | (mant >> 13)));
		}

		// Below smallest binary16 subnormal (2^-24) -> signed zero.
		if (unbiased < -24) {
			return from_bits(sign);
		}

		// Subnormal binary16 range [-24..-15] with round-to-nearest, ties-to-even.
		const std::uint32_t mant = frac | 0x00800000u;
		const int shift = -14 - unbiased;
		const int total_shift = shift + 13;
		std::uint32_t half_mant = mant >> total_shift;
		const std::uint32_t rem_mask = (1u << total_shift) - 1u;
		const std::uint32_t remainder = mant & rem_mask;
		const std::uint32_t tie = 1u << (total_shift - 1);
		if (remainder > tie || (remainder == tie && (half_mant & 1u) != 0)) {
			++half_mant;
		}
		if (half_mant == 0x0400u) {
			// Rounding subnormal overflowed into smallest normal (exp = 1, frac = 0).
			return from_bits(static_cast<std::uint16_t>(sign | 0x0400u));
		}
		return from_bits(static_cast<std::uint16_t>(sign | half_mant));
	}

} // namespace licom::simpleargs
