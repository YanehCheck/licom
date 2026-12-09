#include <cstdint>
#include <gtest/gtest.h>

#include "licom/types/base.hpp"

using namespace licom::types;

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
	constexpr NodeId static_min(NodeId::kStaticMinRaw);
	constexpr NodeId static_max(NodeId::kStaticMaxRaw);
	EXPECT_TRUE(static_min.is_static());
	EXPECT_FALSE(static_min.is_dynamic());
	EXPECT_TRUE(static_min.is_unicast());

	EXPECT_TRUE(static_max.is_static());
	EXPECT_FALSE(static_max.is_dynamic());
	EXPECT_TRUE(static_max.is_unicast());

	constexpr NodeId dynamic_min(NodeId::kDynamicMinRaw);
	constexpr NodeId dynamic_max(NodeId::kDynamicMaxRaw);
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
static_assert(NodeId(NodeId::kStaticMaxRaw).is_static());
static_assert(NodeId(NodeId::kDynamicMinRaw).is_dynamic());
