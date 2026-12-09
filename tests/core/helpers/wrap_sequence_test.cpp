#include <cstdint>
#include <gtest/gtest.h>

#include "licom/helpers/wrap_sequence.hpp"

using namespace licom::helpers;

namespace {

	struct TagA {};
	struct TagB {};

	using Seq16 = WrapSequence<std::uint16_t, TagA>;
	using Seq8 = WrapSequence<std::uint8_t, TagB>;

} // namespace

TEST(WrapSequence, DefaultAndRawAccess) {
	constexpr Seq16 default_seq{};
	EXPECT_EQ(default_seq.raw(), 0u);

	constexpr Seq16 val(42u);
	EXPECT_EQ(val.raw(), 42u);
}

TEST(WrapSequence, NextAndWraparound) {
	constexpr Seq8 mid(10u);
	EXPECT_EQ(mid.next().raw(), 11u);

	constexpr Seq8 max_val(0xFFu);
	EXPECT_EQ(max_val.next().raw(), 0x00u);
}

TEST(WrapSequence, EqualityAndOrdering) {
	constexpr Seq16 a(100u);
	constexpr Seq16 b(100u);
	constexpr Seq16 c(150u);

	EXPECT_EQ(a, b);
	EXPECT_NE(a, c);
	EXPECT_LT(a, c);
	EXPECT_LE(a, b);
	EXPECT_LE(a, c);
	EXPECT_GT(c, a);
	EXPECT_GE(b, a);
	EXPECT_GE(c, a);
}

TEST(WrapSequence, HalfRangeWraparoundOrdering) {
	constexpr Seq8 wrapped_before(0xFFu);
	constexpr Seq8 wrapped_after(0x01u);
	EXPECT_LT(wrapped_before, wrapped_after);
	EXPECT_GT(wrapped_after, wrapped_before);

	constexpr Seq8 base(0x10u);
	constexpr Seq8 ahead_at_limit(0x8Fu);
	constexpr Seq8 behind_at_limit(0x90u);
	EXPECT_LT(base, ahead_at_limit);
	EXPECT_FALSE(base < behind_at_limit);
}
