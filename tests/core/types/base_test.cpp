#include <cstdint>
#include <gtest/gtest.h>

#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/types/requests.hpp"

using namespace licom;
using namespace licom::types;
using licom::helpers::Span;

TEST(NodeId, DefaultAndConstants) {
	constexpr NodeId default_id{};
	EXPECT_EQ(default_id.raw(), 0x0000u);
	EXPECT_TRUE(default_id.is_static());
	EXPECT_FALSE(default_id.is_dynamic());
	EXPECT_FALSE(default_id.is_broadcast());
	EXPECT_TRUE(default_id.is_unicast());
	EXPECT_TRUE(default_id.is_valid());

	EXPECT_EQ(NodeId::broadcast().raw(), 0xFFFFu);
	EXPECT_EQ(NodeId::solicitation().raw(), 0xFFFFu);
	EXPECT_EQ(NodeId::broadcast(), NodeId::solicitation());
	EXPECT_TRUE(NodeId::broadcast().is_broadcast());
	EXPECT_FALSE(NodeId::broadcast().is_unicast());
	EXPECT_FALSE(NodeId::broadcast().is_valid());
	EXPECT_FALSE(NodeId::broadcast().is_static());
	EXPECT_FALSE(NodeId::broadcast().is_dynamic());
}

TEST(NodeId, RangeBoundaries) {
	constexpr NodeId static_min(config::kNodeIdStaticRangeMinRaw);
	constexpr NodeId static_max(config::kNodeIdStaticRangeMaxRaw);
	EXPECT_TRUE(static_min.is_static());
	EXPECT_FALSE(static_min.is_dynamic());
	EXPECT_TRUE(static_min.is_unicast());

	EXPECT_TRUE(static_max.is_static());
	EXPECT_FALSE(static_max.is_dynamic());
	EXPECT_TRUE(static_max.is_unicast());

	constexpr NodeId dynamic_min(config::kNodeIdDynamicRangeMinRaw);
	constexpr NodeId dynamic_max(config::kNodeIdDynamicRangeMaxRaw);
	EXPECT_FALSE(dynamic_min.is_static());
	EXPECT_TRUE(dynamic_min.is_dynamic());
	EXPECT_TRUE(dynamic_min.is_unicast());
	EXPECT_TRUE(dynamic_min.is_valid());

	EXPECT_FALSE(dynamic_max.is_static());
	EXPECT_TRUE(dynamic_max.is_dynamic());
	EXPECT_TRUE(dynamic_max.is_unicast());
	EXPECT_TRUE(dynamic_max.is_valid());
}

TEST(NodeId, PartitionDisjointnessAndOrdering) {
	for (std::uint32_t v = 0; v <= 0xFFFFu; ++v) {
		const NodeId id(static_cast<std::uint16_t>(v));
		const int classes =
			(id.is_static() ? 1 : 0) + (id.is_dynamic() ? 1 : 0) + (id.is_broadcast() ? 1 : 0);
		EXPECT_EQ(classes, 1) << "raw=" << v;
		EXPECT_EQ(id.is_unicast(), !id.is_broadcast()) << "raw=" << v;
		EXPECT_EQ(id.is_valid(), id.is_unicast()) << "raw=" << v;
	}

	constexpr NodeId low(0x0010u);
	constexpr NodeId high(0x0020u);
	EXPECT_LT(low, high);
	EXPECT_NE(low, high);
	EXPECT_EQ(NodeId(0x0010u), low);
}

static_assert(NodeId::broadcast().is_broadcast());
static_assert(!NodeId::broadcast().is_valid());
static_assert(NodeId(config::kNodeIdStaticRangeMaxRaw).is_static());
static_assert(NodeId(config::kNodeIdDynamicRangeMinRaw).is_dynamic());

TEST(HardwareId, AssignBoundsAndView) {
	HardwareId empty{};
	EXPECT_TRUE(empty.empty());
	EXPECT_EQ(empty.length, 0u);
	EXPECT_TRUE(empty.view().empty());

	const std::uint8_t max_bytes[config::kMaxHwIdSize] = {
		0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
		0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu
	};
	HardwareId full{};
	ASSERT_TRUE(full.assign(Span<const std::uint8_t>(max_bytes, sizeof(max_bytes))));
	EXPECT_FALSE(full.empty());
	EXPECT_EQ(full.length, config::kMaxHwIdSize);
	EXPECT_EQ(full.view().size(), config::kMaxHwIdSize);

	const std::uint8_t too_long[config::kMaxHwIdSize + 1u] = {};
	HardwareId untouched = full;
	EXPECT_FALSE(untouched.assign(Span<const std::uint8_t>(too_long, sizeof(too_long))));
	EXPECT_EQ(untouched, full);
}

TEST(HardwareId, LexicographicUnsignedAndPrefixOrdering) {
	const std::uint8_t a_bytes[] = { 0x01u, 0x02u };
	const std::uint8_t b_bytes[] = { 0x01u, 0x02u, 0x00u };
	const std::uint8_t c_bytes[] = { 0x01u, 0x80u }; // 0x80 > 0x02 as unsigned

	HardwareId a{};
	HardwareId b{};
	HardwareId c{};
	ASSERT_TRUE(a.assign(Span<const std::uint8_t>(a_bytes, sizeof(a_bytes))));
	ASSERT_TRUE(b.assign(Span<const std::uint8_t>(b_bytes, sizeof(b_bytes))));
	ASSERT_TRUE(c.assign(Span<const std::uint8_t>(c_bytes, sizeof(c_bytes))));

	EXPECT_LT(a, b);
	EXPECT_GT(b, a);
	EXPECT_LT(b, c);
	EXPECT_LT(a, c);
	EXPECT_NE(a, b);
	EXPECT_LE(a, a);
	EXPECT_GE(c, c);
}
