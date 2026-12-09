#include <array>
#include <gtest/gtest.h>
#include "licom/types/priority.hpp"

using namespace licom::types;

namespace {
	struct Case {
		unsigned levels;
		std::array<std::uint8_t, 8> effective; // indexed by the priority value 0..7
		std::array<unsigned, 8> queue;
	};

	const Case kCases[] = {
		{ 1, { 3, 3, 3, 3, 3, 3, 3, 3 }, { 0, 0, 0, 0, 0, 0, 0, 0 } },
		{ 2, { 3, 3, 3, 3, 3, 3, 3, 7 }, { 0, 0, 0, 0, 0, 0, 0, 1 } },
		{ 4, { 1, 1, 1, 3, 3, 5, 5, 7 }, { 0, 0, 0, 1, 1, 2, 2, 3 } },
		{ 8, { 0, 1, 2, 3, 4, 5, 6, 7 }, { 0, 1, 2, 3, 4, 5, 6, 7 } },
	};
} // namespace

TEST(Priority, MappingIsCorrect) {
	for (const Case& c : kCases) {
		for (unsigned p = 0; p < 8; ++p) {
			const auto priority = Priority::from_bits(static_cast<std::uint8_t>(p));
			EXPECT_EQ(priority.effective(c.levels).bits(), c.effective[p])
				<< "levels=" << c.levels << " priority=" << p;
			EXPECT_EQ(priority.local_index(c.levels), c.queue[p])
				<< "levels=" << c.levels << " priority=" << p;
		}
	}
}

TEST(Priority, EffectivePriorityIsAlwaysAConfiguredLevelAndNeverRaised) {
	for (unsigned levels : { 1u, 2u, 4u, 8u }) {
		for (unsigned p = 0; p < 8; ++p) {
			const unsigned e = Priority::from_bits(static_cast<std::uint8_t>(p)).effective(levels).bits();
			EXPECT_NE((Priority::level_mask(levels) >> e) & 1u, 0u);
			const unsigned lowest = Priority::lowest().effective(levels).bits();
			if (p >= lowest)
				EXPECT_LE(e, p);
		}
	}
}

TEST(Priority, PlvlRoundTrip) {
	for (unsigned levels : { 1u, 2u, 4u, 8u }) {
		EXPECT_EQ(Priority::levels_from_plvl(Priority::plvl_from_levels(levels)), levels);
	}
	EXPECT_EQ(Priority::plvl_from_levels(1), 0);
	EXPECT_EQ(Priority::plvl_from_levels(8), 3);
}

static_assert(Priority::highest().effective(4) == Priority::high());
static_assert(Priority::lowest().effective(2) == Priority::normal());
static_assert(Priority::realtime().local_index(4) == 3);
