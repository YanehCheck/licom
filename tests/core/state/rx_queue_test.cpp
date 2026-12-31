#if LICOM_RX_QUEUE_SLOTS > 0

#include <gtest/gtest.h>

#include "licom/state/rx_queue.hpp"

namespace {

	using licom::types::NodeId;
	using licom::types::RestartEpoch;
	using licom::types::SequenceNumber;

	// 4 slots, 8 levels, 1 reserved, evicting, strict priority, small buffers.
	using Shed = licom::state::RxQueue<4u, 8u, 1u, true, 0u, 64u>;
	// 4 slots, 8 levels, 0 reserved, non-evicting, strict priority.
	using Hold = licom::state::RxQueue<4u, 8u, 0u, false, 0u, 64u>;
	// 8 slots, 8 levels, 0 reserved, non-evicting, burst limit 2.
	using Fair = licom::state::RxQueue<8u, 8u, 0u, false, 2u, 64u>;
	// 4 slots, 1 level (no REALTIME level), 0 reserved, non-evicting, strict priority.
	using Single = licom::state::RxQueue<4u, 1u, 0u, false, 0u, 64u>;
	// Minimal 1-slot non-evicting queue.
	using Tiny = licom::state::RxQueue<1u, 2u, 0u, false, 0u, 16u>;
	// 2-slot evicting queue with 1 reserved slot and burst limit 1.
	using ShedFair = licom::state::RxQueue<2u, 4u, 1u, true, 1u, 16u>;

	template <typename Q>
	bool push(Q& q, std::uint16_t seq, unsigned level, bool reliable = false,
	          std::uint16_t sender = 1u, std::uint16_t epoch = 0u) {
		auto* slot = q.begin_receive();
		if (slot == nullptr) {
			return false;
		}
		slot->meta.sender = NodeId(sender);
		slot->meta.seq = SequenceNumber(seq);
		slot->meta.epoch = RestartEpoch(epoch);
		const bool ok = q.commit(*slot, level, reliable);
		q.discard(*slot);
		return ok;
	}

	template <typename Q> int pop(Q& q) {
		auto* slot = q.take_next();
		if (slot == nullptr) {
			return -1;
		}
		const int seq = slot->meta.seq.raw();
		q.release(*slot);
		return seq;
	}

} // namespace

TEST(RxQueue, StaticConfigurationConstants) {
	EXPECT_EQ(Hold::kStorage, 4u);
	EXPECT_EQ(Shed::kStorage, 5u);
	EXPECT_EQ(Tiny::kStorage, 1u);

	EXPECT_FALSE(Single::is_realtime_level(0u));
	EXPECT_FALSE(Hold::is_realtime_level(0u));
	EXPECT_FALSE(Hold::is_realtime_level(6u));
	EXPECT_TRUE(Hold::is_realtime_level(7u));
	EXPECT_TRUE(Tiny::is_realtime_level(1u));
	EXPECT_FALSE(Tiny::is_realtime_level(0u));
}

TEST(RxQueue, EmptyQueueOperationsReturnNullOrZero) {
	Hold q;
	EXPECT_EQ(q.size(), 0u);
	EXPECT_EQ(q.take_next(), nullptr);
	EXPECT_EQ(q.take_realtime(), nullptr);
	EXPECT_EQ(q.take_oldest_from(NodeId(1)), nullptr);
	EXPECT_FALSE(q.contains(NodeId(1), SequenceNumber(0), RestartEpoch(0)));
	q.purge(NodeId(1));
	q.clear();
	EXPECT_EQ(q.size(), 0u);
}

TEST(RxQueue, StrictPriorityFifoWithinLevel) {
	Hold q;
	ASSERT_TRUE(push(q, 1, 1));
	ASSERT_TRUE(push(q, 2, 5));
	ASSERT_TRUE(push(q, 3, 1));
	ASSERT_TRUE(push(q, 4, 5));
	for (int expected : { 2, 4, 1, 3, -1 }) {
		EXPECT_EQ(pop(q), expected);
	}
	EXPECT_EQ(q.size(), 0u);
}

TEST(RxQueue, SingleLevelFifoAndNoRealtime) {
	Single q;
	ASSERT_TRUE(push(q, 10, 0));
	ASSERT_TRUE(push(q, 20, 0));
	EXPECT_EQ(q.take_realtime(), nullptr);
	EXPECT_EQ(pop(q), 10);
	EXPECT_EQ(pop(q), 20);
	EXPECT_EQ(pop(q), -1);
}

TEST(RxQueue, HoldStopsReceivingWhenFull) {
	Hold q;
	for (std::uint16_t i = 0; i < 4; ++i) {
		ASSERT_TRUE(push(q, i, 1));
	}
	EXPECT_EQ(q.begin_receive(), nullptr);
	EXPECT_EQ(pop(q), 0);
	EXPECT_NE(q.begin_receive(), nullptr);
}

TEST(RxQueue, HoldStopsReceivingWhenAllSlotsAreFillingOrActive) {
	Hold q;
	auto* f1 = q.begin_receive();
	auto* f2 = q.begin_receive();
	auto* f3 = q.begin_receive();
	auto* f4 = q.begin_receive();
	ASSERT_NE(f1, nullptr);
	ASSERT_NE(f2, nullptr);
	ASSERT_NE(f3, nullptr);
	ASSERT_NE(f4, nullptr);
	EXPECT_EQ(q.begin_receive(), nullptr);

	ASSERT_TRUE(q.commit(*f1, 1, false));
	auto* active = q.take_next();
	ASSERT_EQ(active, f1);
	EXPECT_EQ(q.size(), 0u);
	// Still no free slots because f1 is Active and f2..f4 are Filling.
	EXPECT_EQ(q.begin_receive(), nullptr);

	q.discard(*f2);
	q.discard(*f3);
	q.discard(*f4);
	q.release(*active);
	EXPECT_EQ(q.size(), 0u);
	EXPECT_NE(q.begin_receive(), nullptr);
}

TEST(RxQueue, CommitRejectsInvalidLevelAndWrongStates) {
	Hold q;
	auto* slot = q.begin_receive();
	ASSERT_NE(slot, nullptr);

	// Out-of-range level leaves slot in Filling.
	EXPECT_FALSE(q.commit(*slot, 8u, false));
	EXPECT_EQ(slot->state, Hold::SlotState::Filling);
	EXPECT_EQ(q.size(), 0u);

	// Valid commit moves slot to Queued.
	ASSERT_TRUE(q.commit(*slot, 2u, true));
	EXPECT_EQ(slot->state, Hold::SlotState::Queued);

	// Re-committing a Queued slot fails and does not mutate it.
	EXPECT_FALSE(q.commit(*slot, 5u, false));
	EXPECT_EQ(slot->level, 2u);
	EXPECT_TRUE(slot->reliable);

	// discard() and release() on Queued slot are no-ops.
	q.discard(*slot);
	q.release(*slot);
	EXPECT_EQ(slot->state, Hold::SlotState::Queued);

	// Active slot rejects commit() and discard().
	auto* active = q.take_next();
	ASSERT_EQ(active, slot);
	EXPECT_FALSE(q.commit(*active, 3u, false));
	q.discard(*active);
	EXPECT_EQ(active->state, Hold::SlotState::Active);

	// release() frees Active slot; committing a Free slot fails.
	q.release(*active);
	EXPECT_EQ(active->state, Hold::SlotState::Free);
	EXPECT_FALSE(q.commit(*active, 1u, false));
	// discard() and release() on Free slot are no-ops.
	q.discard(*active);
	q.release(*active);
	EXPECT_EQ(active->state, Hold::SlotState::Free);
}

TEST(RxQueue, ReleaseOnFillingSlotIsNoOp) {
	Hold q;
	auto* slot = q.begin_receive();
	ASSERT_NE(slot, nullptr);
	q.release(*slot);
	EXPECT_EQ(slot->state, Hold::SlotState::Filling);
	q.discard(*slot);
	EXPECT_EQ(slot->state, Hold::SlotState::Free);
}

TEST(RxQueue, ReservedSlotIsForRealtimeOnly) {
	Shed q;
	for (std::uint16_t i = 0; i < 3; ++i) {
		ASSERT_TRUE(push(q, i, 3, true));
	}
	EXPECT_FALSE(push(q, 10, 6, true));
	EXPECT_TRUE(push(q, 11, 7, true));
	EXPECT_FALSE(push(q, 12, 7, true)); // Nothing evictable.
	EXPECT_EQ(q.size(), 4u);
}

TEST(RxQueue, ShedFullQueueRealtimeEvictsOrdinaryBestEffort) {
	Shed q;
	ASSERT_TRUE(push(q, 1, 1, true));  // ordinary reliable
	ASSERT_TRUE(push(q, 2, 2, false)); // ordinary best-effort (older, higher)
	ASSERT_TRUE(push(q, 3, 1, false)); // ordinary best-effort (lowest level)
	ASSERT_TRUE(push(q, 4, 7, true));  // realtime occupies reserved slot
	EXPECT_EQ(q.size(), 4u);

	// Queue is completely full; another REALTIME evicts seq 3 (lowest level BE).
	ASSERT_TRUE(push(q, 5, 7, true));
	EXPECT_EQ(q.size(), 4u);
	for (int expected : { 4, 5, 2, 1, -1 }) {
		EXPECT_EQ(pop(q), expected);
	}
}

TEST(RxQueue, EvictsNewestBestEffortOfLowestLevel) {
	Shed q;
	ASSERT_TRUE(push(q, 1, 1));
	ASSERT_TRUE(push(q, 2, 1));
	ASSERT_TRUE(push(q, 3, 2));
	ASSERT_TRUE(push(q, 4, 5, true));
	for (int expected : { 4, 3, 1, -1 }) {
		EXPECT_EQ(pop(q), expected);
	}
}

TEST(RxQueue, NeverEvictsReliableOrEqualOrHigherLevel) {
	Shed q;
	ASSERT_TRUE(push(q, 1, 0, true));
	ASSERT_TRUE(push(q, 2, 3, false));
	ASSERT_TRUE(push(q, 3, 3, false));
	EXPECT_FALSE(push(q, 4, 3, false)); // Equal level cannot evict.
	EXPECT_FALSE(push(q, 5, 2, false)); // Lower level cannot evict.
	EXPECT_EQ(q.size(), 3u);
}

TEST(RxQueue, EvictModeExhaustsStorageWhenExtraSlotIsActive) {
	ShedFair q; // 2 slots + 1 extra = 3 storage
	ASSERT_TRUE(push(q, 1, 0, true));
	ASSERT_TRUE(push(q, 2, 3, true));
	auto* active = q.take_next();
	ASSERT_NE(active, nullptr);
	EXPECT_EQ(active->meta.seq.raw(), 2u);

	// 1 Queued, 1 Active, 1 Free left.
	auto* f1 = q.begin_receive();
	ASSERT_NE(f1, nullptr);
	EXPECT_EQ(q.begin_receive(), nullptr);
	q.discard(*f1);
	q.release(*active);
}

TEST(RxQueue, BurstLimitServesOldestLowerButNotBeforeRealtime) {
	Fair q;
	ASSERT_TRUE(push(q, 100, 0));
	for (std::uint16_t i = 1; i <= 4; ++i) {
		ASSERT_TRUE(push(q, i, 5));
	}
	EXPECT_EQ(pop(q), 1);
	EXPECT_EQ(pop(q), 2);
	ASSERT_TRUE(push(q, 200, 7));
	EXPECT_EQ(pop(q), 200);
	EXPECT_EQ(pop(q), 100);
	EXPECT_EQ(pop(q), 3);
	EXPECT_EQ(pop(q), 4);
	EXPECT_EQ(pop(q), -1);
}

TEST(RxQueue, BurstLimitPicksOldestAmongMultipleLowerLevels) {
	Fair q;
	ASSERT_TRUE(push(q, 10, 2)); // oldest lower
	ASSERT_TRUE(push(q, 11, 0)); // newer, even lower level
	ASSERT_TRUE(push(q, 1, 5));
	ASSERT_TRUE(push(q, 2, 5));
	ASSERT_TRUE(push(q, 3, 5));

	EXPECT_EQ(pop(q), 1);  // streak -> 1
	EXPECT_EQ(pop(q), 2);  // streak -> 2
	EXPECT_EQ(pop(q), 10); // oldest lower-level, streak -> 0
	EXPECT_EQ(pop(q), 3);
	EXPECT_EQ(pop(q), 11);
}

TEST(RxQueue, BurstStreakResetsWhenNoLowerWaitingAndOnClear) {
	Fair q;
	ASSERT_TRUE(push(q, 10, 0));
	ASSERT_TRUE(push(q, 1, 5));
	ASSERT_TRUE(push(q, 2, 5));
	EXPECT_EQ(pop(q), 1);
	EXPECT_EQ(pop(q), 2);

	q.clear();
	ASSERT_TRUE(push(q, 20, 0));
	ASSERT_TRUE(push(q, 3, 5));
	ASSERT_TRUE(push(q, 4, 5));
	ASSERT_TRUE(push(q, 5, 5));
	EXPECT_EQ(pop(q), 3);  // streak 0 -> 1
	EXPECT_EQ(pop(q), 4);  // streak 1 -> 2
	EXPECT_EQ(pop(q), 20); // streak resets -> 0

	EXPECT_EQ(pop(q), 5);
	ASSERT_TRUE(push(q, 30, 0));
	ASSERT_TRUE(push(q, 6, 5));
	ASSERT_TRUE(push(q, 7, 5));
	EXPECT_EQ(pop(q), 6); // streak 1
	EXPECT_EQ(pop(q), 7); // streak 2

	q.purge(NodeId(1));
	ASSERT_TRUE(push(q, 8, 5));
	EXPECT_EQ(pop(q), 8); // lower == nullptr -> streak = 0

	ASSERT_TRUE(push(q, 40, 0));
	ASSERT_TRUE(push(q, 9, 5));
	ASSERT_TRUE(push(q, 10, 5));
	EXPECT_EQ(pop(q), 9);
	EXPECT_EQ(pop(q), 10);
	EXPECT_EQ(pop(q), 40);
}

TEST(RxQueue, TakeRealtimePicksOldestRealtimeSkippingLower) {
	Hold q;
	ASSERT_TRUE(push(q, 1, 1, false, 7));
	ASSERT_TRUE(push(q, 2, 7, false, 8));
	ASSERT_TRUE(push(q, 3, 7, false, 9));
	ASSERT_TRUE(push(q, 4, 6, false, 7));

	auto* rt1 = q.take_realtime();
	ASSERT_NE(rt1, nullptr);
	EXPECT_EQ(rt1->meta.seq.raw(), 2u);
	q.release(*rt1);

	auto* rt2 = q.take_realtime();
	ASSERT_NE(rt2, nullptr);
	EXPECT_EQ(rt2->meta.seq.raw(), 3u);
	q.release(*rt2);

	EXPECT_EQ(q.take_realtime(), nullptr);
	EXPECT_EQ(q.size(), 2u);
}

TEST(RxQueue, TakeOldestFromSenderIgnoresPriorityAndReturnsNullIfMissing) {
	Hold q;
	ASSERT_TRUE(push(q, 1, 1, false, 7));
	ASSERT_TRUE(push(q, 2, 5, false, 8));
	ASSERT_TRUE(push(q, 3, 6, false, 7));
	EXPECT_EQ(q.take_oldest_from(NodeId(99)), nullptr);
	EXPECT_EQ(q.take_realtime(), nullptr);

	auto* slot = q.take_oldest_from(NodeId(7));
	ASSERT_NE(slot, nullptr);
	EXPECT_EQ(slot->meta.seq.raw(), 1u);
	q.release(*slot);

	slot = q.take_oldest_from(NodeId(7));
	ASSERT_NE(slot, nullptr);
	EXPECT_EQ(slot->meta.seq.raw(), 3u);
	q.release(*slot);

	EXPECT_EQ(q.take_oldest_from(NodeId(7)), nullptr);
}

TEST(RxQueue, ContainsPurgeAndClearSpareActiveAndFillingSlots) {
	Hold q;
	ASSERT_TRUE(push(q, 1, 1, false, 7, 0));
	ASSERT_TRUE(push(q, 2, 1, false, 8, 0));
	ASSERT_TRUE(push(q, 3, 1, false, 7, 2));

	EXPECT_TRUE(q.contains(NodeId(7), SequenceNumber(1), RestartEpoch(0)));
	EXPECT_FALSE(q.contains(NodeId(7), SequenceNumber(1), RestartEpoch(1)));
	EXPECT_TRUE(q.contains(NodeId(7), SequenceNumber(3), RestartEpoch(2)));

	auto* filling = q.begin_receive();
	ASSERT_NE(filling, nullptr);
	filling->meta.sender = NodeId(7);
	filling->meta.seq = SequenceNumber(42);
	filling->meta.epoch = RestartEpoch(0);
	EXPECT_FALSE(q.contains(NodeId(7), SequenceNumber(42), RestartEpoch(0)));

	auto* active = q.take_oldest_from(NodeId(7));
	ASSERT_NE(active, nullptr);
	EXPECT_EQ(active->meta.seq.raw(), 1u);
	EXPECT_FALSE(q.contains(NodeId(7), SequenceNumber(1), RestartEpoch(0)));

	q.purge(NodeId(7));
	EXPECT_EQ(q.size(), 1u);
	EXPECT_EQ(active->state, Hold::SlotState::Active);
	EXPECT_EQ(filling->state, Hold::SlotState::Filling);

	q.clear();
	EXPECT_EQ(q.size(), 0u);
	EXPECT_EQ(active->state, Hold::SlotState::Active);
	EXPECT_EQ(filling->state, Hold::SlotState::Filling);

	q.discard(*filling);
	q.release(*active);
}

TEST(RxQueue, PreservesMetaAndPayloadBytes) {
	Tiny q;
	auto* slot = q.begin_receive();
	ASSERT_NE(slot, nullptr);
	slot->meta.sender = NodeId(42);
	slot->meta.seq = SequenceNumber(1234);
	slot->meta.epoch = RestartEpoch(9);
	slot->meta.rx_time_us = 123456u;
	slot->meta.rx_ms = 789u;
	slot->length = 4u;
	slot->data[0] = 0xDE;
	slot->data[1] = 0xAD;
	slot->data[2] = 0xBE;
	slot->data[3] = 0xEF;
	ASSERT_TRUE(q.commit(*slot, 1u, true));

	auto* out = q.take_next();
	ASSERT_NE(out, nullptr);
	EXPECT_EQ(out->meta.sender, NodeId(42));
	EXPECT_EQ(out->meta.seq, SequenceNumber(1234));
	EXPECT_EQ(out->meta.epoch, RestartEpoch(9));
	EXPECT_EQ(out->meta.rx_time_us, 123456u);
	EXPECT_EQ(out->meta.rx_ms, 789u);
	EXPECT_TRUE(out->reliable);
	EXPECT_EQ(out->level, 1u);
	EXPECT_EQ(out->length, 4u);
	EXPECT_EQ(out->data[0], 0xDE);
	EXPECT_EQ(out->data[1], 0xAD);
	EXPECT_EQ(out->data[2], 0xBE);
	EXPECT_EQ(out->data[3], 0xEF);
	q.release(*out);
}

#endif // LICOM_RX_QUEUE_SLOTS > 0
