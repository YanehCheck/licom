#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include "licom/state/request_table.hpp"
#include "licom/types/reason.hpp"

namespace {

	using licom::Status;
	using licom::helpers::Span;
	using licom::state::RequestEntry;
	using licom::state::RequestTable;
	using licom::state::SectionModifiers;
	using licom::types::ApplicationService;
	using licom::types::NackReason;
	using licom::types::NodeId;
	using licom::types::ResponseStatus;
	using licom::types::SequenceNumber;
	using licom::types::TransactionId;

	void dummy_response(NodeId, ApplicationService, TransactionId, ResponseStatus,
	                    Span<const std::uint8_t>, const SectionModifiers& modifiers, void*) {
	}

	void dummy_failure(NodeId, ApplicationService, TransactionId, NackReason, void*) {}

} // namespace

TEST(RequestTableTest, AllocateTxIdIsUniquePerDest) {
	RequestTable table;
	const NodeId dest_a(1u);
	const NodeId dest_b(2u);

	std::uint8_t tx1 = 0u;
	std::uint8_t tx2 = 0u;
	ASSERT_TRUE(table.allocate_tx_id(dest_a, tx1));
	ASSERT_EQ(table.insert(dest_a, tx1, SequenceNumber(10u), 0u, 1000u), Status::Ok);

	ASSERT_TRUE(table.allocate_tx_id(dest_a, tx2));
	EXPECT_NE(tx1, tx2);

	EXPECT_FALSE(table.in_use(dest_b, tx1));
	ASSERT_EQ(table.insert(dest_b, tx1, SequenceNumber(11u), 0u, 1000u), Status::Ok);
	EXPECT_EQ(table.size(), 2u);
}

TEST(RequestTableTest, InsertDuplicateReturnsAlreadyExists) {
	RequestTable table;
	const NodeId dest(5u);

	EXPECT_EQ(table.insert(dest, 7u, SequenceNumber(1u), 0u, 500u), Status::Ok);
	EXPECT_EQ(table.insert(dest, 7u, SequenceNumber(2u), 0u, 600u), Status::AlreadyExists);
	EXPECT_EQ(table.size(), 1u);
}

TEST(RequestTableTest, InsertRespectsCapacity) {
	RequestTable table;
	const NodeId dest(1u);

	for (std::size_t i = 0u; i < RequestTable::kCapacity; ++i) {
		ASSERT_EQ(table.insert(dest, static_cast<std::uint8_t>(i),
		                       SequenceNumber(static_cast<std::uint16_t>(i)), 0u, 1000u),
		          Status::Ok);
	}
	EXPECT_EQ(table.size(), RequestTable::kCapacity);
	EXPECT_EQ(table.insert(dest, static_cast<std::uint8_t>(RequestTable::kCapacity),
	                       SequenceNumber(99u), 0u, 1000u),
	          Status::NoResources);
}

TEST(RequestTableTest, FindStoresPerRequestCallbacksAndCtx) {
	RequestTable table;
	const NodeId dest(3u);
	int ctx_val = 42;

	ASSERT_EQ(table.insert(dest, 9u, SequenceNumber(20u), 2u, 1500u, dummy_response, dummy_failure,
	                       &ctx_val),
	          Status::Ok);

	const RequestEntry* entry = table.find(dest, 9u);
	ASSERT_NE(entry, nullptr);
	EXPECT_EQ(entry->dest, dest);
	EXPECT_EQ(entry->tx_id, 9u);
	EXPECT_EQ(entry->seq, SequenceNumber(20u));
	EXPECT_EQ(entry->srv, 2u);
	EXPECT_EQ(entry->deadline_ms, 1500u);
	EXPECT_EQ(entry->on_response, dummy_response);
	EXPECT_EQ(entry->on_failure, dummy_failure);
	EXPECT_EQ(entry->user_ctx, &ctx_val);

	EXPECT_EQ(table.find(dest, 10u), nullptr);
	EXPECT_EQ(table.find(NodeId(4u), 9u), nullptr);
}

TEST(RequestTableTest, RemoveByTxIdAndSeq) {
	RequestTable table;
	const NodeId dest(1u);

	ASSERT_EQ(table.insert(dest, 1u, SequenceNumber(100u), 0u, 1000u), Status::Ok);
	ASSERT_EQ(table.insert(dest, 2u, SequenceNumber(101u), 0u, 1000u), Status::Ok);

	EXPECT_TRUE(table.remove(dest, 1u));
	EXPECT_FALSE(table.remove(dest, 1u));
	EXPECT_EQ(table.find(dest, 1u), nullptr);
	EXPECT_EQ(table.size(), 1u);

	EXPECT_TRUE(table.remove_by_seq(dest, SequenceNumber(101u)));
	EXPECT_FALSE(table.remove_by_seq(dest, SequenceNumber(101u)));
	EXPECT_EQ(table.size(), 0u);
}

TEST(RequestTableTest, RemovePeerClearsOnlyMatchingPeer) {
	RequestTable table;
	const NodeId peer_a(10u);
	const NodeId peer_b(20u);

	ASSERT_EQ(table.insert(peer_a, 1u, SequenceNumber(1u), 0u, 1000u), Status::Ok);
	ASSERT_EQ(table.insert(peer_a, 2u, SequenceNumber(2u), 0u, 1000u), Status::Ok);
	ASSERT_EQ(table.insert(peer_b, 1u, SequenceNumber(3u), 0u, 1000u), Status::Ok);

	table.remove_peer(peer_a);
	EXPECT_EQ(table.size(), 1u);
	EXPECT_EQ(table.find(peer_a, 1u), nullptr);
	EXPECT_EQ(table.find(peer_a, 2u), nullptr);
	EXPECT_NE(table.find(peer_b, 1u), nullptr);
}

TEST(RequestTableTest, ExpireRemovesOverdueAndHandlesWrapAround) {
	RequestTable table;
	const NodeId dest(1u);

	ASSERT_EQ(table.insert(dest, 1u, SequenceNumber(1u), 0u, 0xFFFFFFF0u), Status::Ok);
	ASSERT_EQ(table.insert(dest, 2u, SequenceNumber(2u), 0u, 50u), Status::Ok);
	ASSERT_EQ(table.insert(dest, 3u, SequenceNumber(3u), 0u, 10u), Status::Ok);

	std::vector<std::uint8_t> expired_tx_ids;
	const std::size_t count = table.expire(
		10u, [&expired_tx_ids](const RequestEntry& e) { expired_tx_ids.push_back(e.tx_id); });

	EXPECT_EQ(count, 2u);
	ASSERT_EQ(expired_tx_ids.size(), 2u);
	EXPECT_EQ(table.size(), 1u);
	EXPECT_NE(table.find(dest, 2u), nullptr);
}

TEST(RequestTableTest, ClearResetsEntriesAndNextTxId) {
	RequestTable table;
	const NodeId dest(1u);

	std::uint8_t first = 0u;
	ASSERT_TRUE(table.allocate_tx_id(dest, first));
	ASSERT_EQ(table.insert(dest, first, SequenceNumber(1u), 0u, 1000u), Status::Ok);

	table.clear();
	EXPECT_EQ(table.size(), 0u);

	std::uint8_t after_clear = 0u;
	ASSERT_TRUE(table.allocate_tx_id(dest, after_clear));
	EXPECT_EQ(after_clear, first);
}
