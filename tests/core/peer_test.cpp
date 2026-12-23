#include <gtest/gtest.h>

#include <cstdint>

#include "licom/state/link_state.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/state/replay_window.hpp"

using namespace licom::state;
using namespace licom::types;

namespace {

	LinkAddress make_addr(std::uint8_t last_byte) {
		LinkAddress addr{};
		addr.length = 4u;
		addr.bytes[0] = 192u;
		addr.bytes[1] = 168u;
		addr.bytes[2] = 1u;
		addr.bytes[3] = last_byte;
		return addr;
	}

	Capabilities make_caps(NodeType type = NodeType::Node, bool volatile_epoch = false) {
		Capabilities caps{};
		caps.ntype = type;
		caps.volatile_only = volatile_epoch;
		return caps;
	}

} // namespace

TEST(ReplayWindow, CheckDoesNotMutate) {
	ReplayWindow<SequenceNumber> win{};
	EXPECT_FALSE(win.initialized());
	EXPECT_EQ(win.check(SequenceNumber(10u)), WindowResult::Newer);
	EXPECT_FALSE(win.initialized());

	EXPECT_EQ(win.accept(SequenceNumber(10u)), WindowResult::Newer);
	EXPECT_TRUE(win.initialized());
	EXPECT_EQ(win.max_seq(), 10u);
}

TEST(ReplayWindow, InOrderDupAndOutOfOrder) {
	ReplayWindow<SequenceNumber> win{};
	ASSERT_EQ(win.accept(SequenceNumber(10u)), WindowResult::Newer);
	EXPECT_EQ(win.accept(SequenceNumber(10u)), WindowResult::Duplicate);

	ASSERT_EQ(win.accept(SequenceNumber(15u)), WindowResult::Newer);
	EXPECT_EQ(win.check(SequenceNumber(12u)), WindowResult::OutOfOrder);
	// check() doesn't mark seen
	EXPECT_EQ(win.accept(SequenceNumber(12u)), WindowResult::OutOfOrder);
	EXPECT_EQ(win.accept(SequenceNumber(12u)), WindowResult::Duplicate);

	// 10 is still inside the 32-window
	EXPECT_EQ(win.accept(SequenceNumber(10u)), WindowResult::Duplicate);
}

TEST(ReplayWindow, TooOldRejected) {
	ReplayWindow<SequenceNumber> win{};
	ASSERT_EQ(win.accept(SequenceNumber(100u)), WindowResult::Newer);
	// Distance 31 is still inside
	EXPECT_EQ(win.check(SequenceNumber(69u)), WindowResult::OutOfOrder);
	// Distance 32 is outside the window.
	EXPECT_EQ(win.check(SequenceNumber(68u)), WindowResult::TooOld);
	EXPECT_EQ(win.accept(SequenceNumber(68u)), WindowResult::TooOld);
}

TEST(ReplayWindow, LargeJumpClearsHistory) {
	ReplayWindow<SequenceNumber> win{};
	ASSERT_EQ(win.accept(SequenceNumber(10u)), WindowResult::Newer);
	ASSERT_EQ(win.accept(SequenceNumber(50u)), WindowResult::Newer); // shift = 40 >= 32
	EXPECT_EQ(win.check(SequenceNumber(49u)), WindowResult::OutOfOrder);
	EXPECT_EQ(win.check(SequenceNumber(10u)), WindowResult::TooOld);
}

TEST(ReplayWindow, WrapAround16Bit) {
	ReplayWindow<SequenceNumber> win{};
	ASSERT_EQ(win.accept(SequenceNumber(0xFFFEu)), WindowResult::Newer);
	ASSERT_EQ(win.accept(SequenceNumber(0x0002u)), WindowResult::Newer); // +4
	EXPECT_EQ(win.max_seq(), 0x0002u);

	EXPECT_EQ(win.accept(SequenceNumber(0xFFFFu)), WindowResult::OutOfOrder);
	EXPECT_EQ(win.accept(SequenceNumber(0xFFFFu)), WindowResult::Duplicate);
	EXPECT_EQ(win.accept(SequenceNumber(0xFFFEu)), WindowResult::Duplicate);
	EXPECT_EQ(win.check(SequenceNumber(0x0001u)), WindowResult::OutOfOrder);
}

TEST(ReplayWindow, ResetClearsState) {
	ReplayWindow<CryptoSequence> win{};
	ASSERT_EQ(win.accept(CryptoSequence(500u)), WindowResult::Newer);
	win.reset();
	EXPECT_FALSE(win.initialized());
	EXPECT_EQ(win.check(CryptoSequence(0u)), WindowResult::Newer);
}

TEST(PeerTable, UpsertFindAndRemove) {
	PeerTable table{};
	const NodeId id(0x0007u);
	const LinkAddress addr = make_addr(7u);

	EXPECT_EQ(table.find(id), nullptr);
	PeerEntry* entry = table.upsert(id, addr, RestartEpoch(1u), make_caps(), 1000u, 100u);
	ASSERT_NE(entry, nullptr);
	EXPECT_EQ(table.size(), 1u);
	EXPECT_EQ(table.find(id), entry);
	EXPECT_EQ(entry->addr, addr);
	EXPECT_EQ(entry->epoch, RestartEpoch(1u));

	// Update address and refresh TTL.
	const LinkAddress new_addr = make_addr(77u);
	ASSERT_NE(table.upsert(id, new_addr, RestartEpoch(1u), make_caps(), 1000u, 500u), nullptr);
	EXPECT_EQ(table.size(), 1u);
	EXPECT_EQ(table.find(id)->addr, new_addr);

	EXPECT_TRUE(table.remove(id));
	EXPECT_FALSE(table.remove(id));
	EXPECT_EQ(table.size(), 0u);
	EXPECT_EQ(table.find(id), nullptr);
}

TEST(PeerTable, ClassifyEpochAndWrap) {
	PeerEntry entry{};
	entry.occupied = true;
	entry.epoch = RestartEpoch(250u);
	entry.caps = make_caps(NodeType::Node, false);

	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(250u)), EpochAction::SameRun);
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(251u)), EpochAction::Restarted);
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(10u)),
	          EpochAction::Restarted); // +16
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(121u)), EpochAction::Restarted); // +127
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(122u)), EpochAction::StaleDrop); // +128
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(249u)), EpochAction::StaleDrop); // -1

	entry.caps = make_caps(NodeType::Node, true);
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(249u)), EpochAction::Restarted);
	EXPECT_EQ(PeerTable::classify_epoch(entry, RestartEpoch(250u)), EpochAction::SameRun);
}

TEST(PeerTable, ExpireWithClockWrap) {
	PeerTable table{};
	const std::uint32_t start = 0xFFFFFF00u; // near 32-bit wrap

	ASSERT_NE(table.upsert(NodeId(1u), make_addr(1u), RestartEpoch(0u), make_caps(), 500u, start),
	          nullptr);
	ASSERT_NE(table.upsert(NodeId(2u), make_addr(2u), RestartEpoch(0u), make_caps(), 0u, start,
	          true),
	          nullptr);

	EXPECT_EQ(table.expire(start + 499u), 0u);
	EXPECT_EQ(table.size(), 2u);

	EXPECT_EQ(table.expire(start + 500u), 1u);
	EXPECT_EQ(table.find(NodeId(1u)), nullptr);
	ASSERT_NE(table.find(NodeId(2u)), nullptr); // permanent never expires
}

TEST(PeerTable, EvictsObserverFirstWhenFull) {
	PeerTable table{};
	// Slot 0 = OBSERVER, rest = NODE
	ASSERT_NE(table.upsert(NodeId(0x0100u), make_addr(0u), RestartEpoch(0u),
	                       make_caps(NodeType::Observer), 1000u, 0u),
	          nullptr);
	for (std::size_t i = 1; i < PeerTable::kCapacity; ++i) {
		ASSERT_NE(table.upsert(NodeId(static_cast<std::uint16_t>(i)),
		                       make_addr(static_cast<std::uint8_t>(i)), RestartEpoch(0u),
		                       make_caps(NodeType::Node), 1000u, 0u),
		          nullptr);
	}
	ASSERT_EQ(table.size(), PeerTable::kCapacity);

	// New NODE should evict the OBSERVER
	const NodeId newcomer(0x0200u);
	ASSERT_NE(table.upsert(newcomer, make_addr(99u), RestartEpoch(0u), make_caps(NodeType::Node),
	                       1000u, 0u),
	          nullptr);
	EXPECT_EQ(table.find(NodeId(0x0100u)), nullptr);
	EXPECT_NE(table.find(newcomer), nullptr);

	// Now no OBSERVER remains; another insert must fail
	EXPECT_EQ(table.upsert(NodeId(0x0300u), make_addr(100u), RestartEpoch(0u),
	                       make_caps(NodeType::Node), 1000u, 0u),
	          nullptr);
}

TEST(LinkState, SequenceAllocationWraps) {
	LinkState state{};
	state.next_seq = SequenceNumber(0xFFFFu);
	EXPECT_EQ(state.allocate_seq(), SequenceNumber(0xFFFFu));
	EXPECT_EQ(state.allocate_seq(), SequenceNumber(0x0000u));
}
