#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE || \
	LICOM_ENABLE_OTA

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>

#include <gtest/gtest.h>

#include "licom/simpleargs/type.hpp"

using namespace licom::simpleargs;

namespace {
	std::uint32_t bits_of(float f) {
		std::uint32_t out = 0;
		std::memcpy(&out, &f, sizeof(out));
		return out;
	}
} // namespace

TEST(SimpleArgsHalf, DecodeKnownValues) {
	EXPECT_EQ(bits_of(Half::from_bits(0x3C00u).to_float()), bits_of(1.0f));
	EXPECT_EQ(bits_of(Half::from_bits(0xC000u).to_float()), bits_of(-2.0f));
	EXPECT_EQ(bits_of(Half::from_bits(0x7C00u).to_float()),
	          bits_of(std::numeric_limits<float>::infinity()));
	EXPECT_EQ(bits_of(Half::from_bits(0x0001u).to_float()), bits_of(std::ldexp(1.0f, -24)));
	EXPECT_EQ(Half::from_bits(0x7BFFu).to_float(), 65504.0f);
	EXPECT_TRUE(std::isinf(Half::from_bits(0x7C00u).to_float()));
	EXPECT_EQ(Half::from_bits(0x0001u).to_float(), std::ldexp(1.0f, -24));
	EXPECT_TRUE(std::isnan(Half::from_bits(0x7E00u).to_float()));
}

TEST(SimpleArgsHalf, EncodeKnownValues) {
	EXPECT_EQ(Half::from_float(1.0f).bits(), 0x3C00u);
	EXPECT_EQ(Half::from_float(-2.0f).bits(), 0xC000u);
	EXPECT_EQ(Half::from_float(65504.0f).bits(), 0x7BFFu);
	EXPECT_EQ(Half::from_float(std::numeric_limits<float>::infinity()).bits(), 0x7C00u);

	const Half nan_half = Half::from_float(std::numeric_limits<float>::quiet_NaN());
	EXPECT_EQ((nan_half.bits() & 0x7C00u), 0x7C00u);
	EXPECT_NE((nan_half.bits() & 0x03FFu), 0u);
	EXPECT_TRUE(std::isnan(nan_half.to_float()));
	EXPECT_EQ(Half::from_float(65520.0f).bits(), 0x7C00u);
	EXPECT_EQ(Half::from_float(1e-10f).bits(), 0x0000u);
}

TEST(SimpleArgsHalf, EveryBitPatternRoundTrips) {
	for (std::uint32_t bits = 0; bits <= 0xFFFFu; ++bits) {
		const Half h = Half::from_bits(static_cast<std::uint16_t>(bits));
		const float f = h.to_float();
		if (std::isnan(f)) {
			EXPECT_TRUE(std::isnan(Half::from_float(f).to_float())) << bits;
		}
		else {
			EXPECT_EQ(Half::from_float(f).bits(), h.bits()) << bits;
		}
	}
}

TEST(SimpleArgsHalf, RoundsToNearestEven) {
	EXPECT_EQ(Half::from_float(1.0f + std::ldexp(1.0f, -11)).bits(), 0x3C00u);
	EXPECT_EQ(Half::from_float(1.0f + std::ldexp(1.0f, -11) + std::ldexp(1.0f, -20)).bits(),
	          0x3C01u);
}

#endif // LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||
       // LICOM_ENABLE_OTA
