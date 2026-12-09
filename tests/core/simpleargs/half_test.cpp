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

TEST(Half, EveryBitPatternRoundTrips) {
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

TEST(Half, RoundsToNearestEven) {
	EXPECT_EQ(Half::from_float(1.0f + std::ldexp(1.0f, -11)).bits(), 0x3C00u);
	EXPECT_EQ(Half::from_float(1.0f + std::ldexp(1.0f, -11) + std::ldexp(1.0f, -20)).bits(),
	          0x3C01u);
}

TEST(SimpleArgsType, FactoriesAndPredicates) {
	const Type t_default;
	EXPECT_EQ(t_default.raw(), 0x00u);
	EXPECT_EQ(t_default, Type::Tag::Void);
	EXPECT_TRUE(t_default.is_known());
	EXPECT_FALSE(t_default.is_valid_element());
	EXPECT_EQ(t_default.fixed_size(), 0u);

	EXPECT_EQ(Type::bool_type().fixed_size(), 1u);
	EXPECT_EQ(Type::u8().fixed_size(), 1u);
	EXPECT_EQ(Type::i8().fixed_size(), 1u);
	EXPECT_TRUE(Type::bool_type().is_valid_element());
	EXPECT_TRUE(Type::u8().is_valid_element());
	EXPECT_TRUE(Type::i8().is_valid_element());

	EXPECT_EQ(Type::u16().fixed_size(), 2u);
	EXPECT_EQ(Type::i16().fixed_size(), 2u);
	EXPECT_EQ(Type::f16().fixed_size(), 2u);

	EXPECT_EQ(Type::u32().fixed_size(), 4u);
	EXPECT_EQ(Type::i32().fixed_size(), 4u);
	EXPECT_EQ(Type::f32().fixed_size(), 4u);

	EXPECT_EQ(Type::u64().fixed_size(), 8u);
	EXPECT_EQ(Type::i64().fixed_size(), 8u);
	EXPECT_EQ(Type::f64().fixed_size(), 8u);
	EXPECT_TRUE(Type::f64().is_valid_element());

	EXPECT_EQ(Type::str().fixed_size(), 0u);
	EXPECT_EQ(Type::bytes().fixed_size(), 0u);
	EXPECT_EQ(Type::array().fixed_size(), 0u);
	EXPECT_FALSE(Type::str().is_valid_element());
	EXPECT_FALSE(Type::bytes().is_valid_element());
	EXPECT_FALSE(Type::array().is_valid_element());

	const Type reserved_tag = Type::from_raw(0x10u);
	EXPECT_EQ(reserved_tag.raw(), 0x10u);
	EXPECT_FALSE(reserved_tag.is_known());
	EXPECT_FALSE(reserved_tag.is_valid_element());
	EXPECT_EQ(reserved_tag.fixed_size(), 0u);
}

TEST(SimpleArgsType, TypeOfTraitsMatch) {
	EXPECT_EQ(type_of_v<bool>, Type::bool_type());
	EXPECT_EQ(type_of_v<std::uint8_t>, Type::u8());
	EXPECT_EQ(type_of_v<std::int8_t>, Type::i8());
	EXPECT_EQ(type_of_v<std::uint16_t>, Type::u16());
	EXPECT_EQ(type_of_v<std::int16_t>, Type::i16());
	EXPECT_EQ(type_of_v<std::uint32_t>, Type::u32());
	EXPECT_EQ(type_of_v<std::int32_t>, Type::i32());
	EXPECT_EQ(type_of_v<std::uint64_t>, Type::u64());
	EXPECT_EQ(type_of_v<std::int64_t>, Type::i64());
	EXPECT_EQ(type_of_v<Half>, Type::f16());
	EXPECT_EQ(type_of_v<float>, Type::f32());
	EXPECT_EQ(type_of_v<double>, Type::f64());
}
