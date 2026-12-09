#include <cstddef>
#include <cstdint>
#include <gtest/gtest.h>

#include "licom/helpers/span.hpp"

using namespace licom::helpers;

TEST(Span, DefaultConstructedIsEmpty) {
	constexpr Span<int> empty_span{};
	EXPECT_EQ(empty_span.data(), nullptr);
	EXPECT_EQ(empty_span.size(), 0u);
	EXPECT_TRUE(empty_span.empty());
}

TEST(Span, PointerAndSizeConstruction) {
	int raw_data[3] = { 10, 20, 30 };
	Span<int> s(raw_data, 3u);

	EXPECT_EQ(s.data(), raw_data);
	EXPECT_EQ(s.size(), 3u);
	EXPECT_FALSE(s.empty());
	EXPECT_EQ(s[0], 10);
	EXPECT_EQ(s[1], 20);
	EXPECT_EQ(s[2], 30);
}

TEST(Span, ArrayConstructionAndMutation) {
	std::uint8_t buf[4] = { 0x01u, 0x02u, 0x03u, 0x04u };
	Span<std::uint8_t> s(buf);

	EXPECT_EQ(s.size(), 4u);
	EXPECT_FALSE(s.empty());
	s[2] = 0xFFu;
	EXPECT_EQ(buf[2], 0xFFu);
}
