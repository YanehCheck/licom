#include <cstddef>
#include <cstdint>
#include <vector>

#include <gtest/gtest.h>

#include "licom/state/pubsub_state.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"

using namespace licom;
using namespace licom::state;
using namespace licom::types;

TEST(SubscriptionSet, InsertContainsRemoveAndClear) {
	SubscriptionSet set{};
	const TopicId t1(1u);
	const TopicId t2(2u);

	EXPECT_EQ(set.size(), 0u);
	EXPECT_FALSE(set.contains(t1));

	ASSERT_EQ(set.insert(t1), Status::Ok);
	EXPECT_EQ(set.size(), 1u);
	EXPECT_TRUE(set.contains(t1));
	EXPECT_FALSE(set.contains(t2));

	ASSERT_EQ(set.insert(t1), Status::Ok);
	EXPECT_EQ(set.size(), 1u);

	ASSERT_EQ(set.insert(t2), Status::Ok);
	EXPECT_EQ(set.size(), 2u);

	std::vector<TopicId> seen;
	set.for_each([&](TopicId t) { seen.push_back(t); });
	EXPECT_EQ(seen.size(), 2u);

	EXPECT_TRUE(set.remove(t1));
	EXPECT_FALSE(set.remove(t1));
	EXPECT_FALSE(set.contains(t1));
	EXPECT_TRUE(set.contains(t2));
	EXPECT_EQ(set.size(), 1u);

	set.clear();
	EXPECT_EQ(set.size(), 0u);
	EXPECT_FALSE(set.contains(t2));
}

TEST(SubscriptionSet, CapacityLimit) {
	SubscriptionSet set{};
	for (std::size_t i = 0u; i < SubscriptionSet::kCapacity; ++i) {
		ASSERT_EQ(set.insert(TopicId(static_cast<std::uint16_t>(i + 1u))), Status::Ok);
	}
	EXPECT_EQ(set.size(), SubscriptionSet::kCapacity);

	const TopicId overflow(static_cast<std::uint16_t>(SubscriptionSet::kCapacity + 1u));
	EXPECT_EQ(set.insert(overflow), Status::NoResources);
	EXPECT_FALSE(set.contains(overflow));

	ASSERT_TRUE(set.remove(TopicId(1u)));
	ASSERT_EQ(set.insert(overflow), Status::Ok);
	EXPECT_TRUE(set.contains(overflow));
}

#if LICOM_ENABLE_SUBSCRIBER_TRACKING

TEST(SubscriberTable, RegisterAndUnregisterTopics) {
	SubscriberTable table{};
	const TopicId t1(10u);

	EXPECT_FALSE(table.is_registered(t1));
	EXPECT_FALSE(table.unregister_topic(t1));

	ASSERT_EQ(table.register_topic(t1), Status::Ok);
	EXPECT_TRUE(table.is_registered(t1));
	ASSERT_EQ(table.register_topic(t1), Status::Ok);

	EXPECT_TRUE(table.unregister_topic(t1));
	EXPECT_FALSE(table.is_registered(t1));
}

TEST(SubscriberTable, TopicCapacityLimit) {
	SubscriberTable table{};
	for (std::size_t i = 0u; i < SubscriberTable::kMaxTopics; ++i) {
		ASSERT_EQ(table.register_topic(TopicId(static_cast<std::uint16_t>(i + 1u))), Status::Ok);
	}

	const TopicId overflow(static_cast<std::uint16_t>(SubscriberTable::kMaxTopics + 1u));
	EXPECT_EQ(table.register_topic(overflow), Status::NoResources);
	EXPECT_FALSE(table.is_registered(overflow));

	ASSERT_TRUE(table.unregister_topic(TopicId(1u)));
	ASSERT_EQ(table.register_topic(overflow), Status::Ok);
	EXPECT_TRUE(table.is_registered(overflow));
}

TEST(SubscriberTable, AddRemoveAndCountSubscribers) {
	SubscriberTable table{};
	const TopicId t1(5u);
	const TopicId unregistered(99u);
	const NodeId p1(1u);
	const NodeId p2(2u);

	EXPECT_EQ(table.add_subscriber(unregistered, p1), Status::NotFound);
	EXPECT_EQ(table.subscriber_count(unregistered), 0u);
	EXPECT_TRUE(table.first_subscriber(unregistered).is_broadcast());

	ASSERT_EQ(table.register_topic(t1), Status::Ok);
	EXPECT_EQ(table.subscriber_count(t1), 0u);
	EXPECT_TRUE(table.first_subscriber(t1).is_broadcast());

	ASSERT_EQ(table.add_subscriber(t1, p1), Status::Ok);
	ASSERT_EQ(table.add_subscriber(t1, p1), Status::Ok);
	EXPECT_EQ(table.subscriber_count(t1), 1u);
	EXPECT_EQ(table.first_subscriber(t1), p1);

	ASSERT_EQ(table.add_subscriber(t1, p2), Status::Ok);
	EXPECT_EQ(table.subscriber_count(t1), 2u);

	std::vector<NodeId> subs;
	table.for_each_subscriber(t1, [&](NodeId id) { subs.push_back(id); });
	EXPECT_EQ(subs.size(), 2u);

	EXPECT_TRUE(table.remove_subscriber(t1, p1));
	EXPECT_FALSE(table.remove_subscriber(t1, p1));
	EXPECT_EQ(table.subscriber_count(t1), 1u);
	EXPECT_EQ(table.first_subscriber(t1), p2);

	EXPECT_TRUE(table.remove_subscriber(t1, p2));
	EXPECT_EQ(table.subscriber_count(t1), 0u);
	EXPECT_TRUE(table.first_subscriber(t1).is_broadcast());
}

TEST(SubscriberTable, SubscriberCapacityLimit) {
	SubscriberTable table{};
	const TopicId t1(7u);
	ASSERT_EQ(table.register_topic(t1), Status::Ok);

	for (std::size_t i = 0u; i < SubscriberTable::kMaxSubscribers; ++i) {
		ASSERT_EQ(table.add_subscriber(t1, NodeId(static_cast<std::uint16_t>(i + 1u))), Status::Ok);
	}
	EXPECT_EQ(table.subscriber_count(t1), SubscriberTable::kMaxSubscribers);

	const NodeId overflow(static_cast<std::uint16_t>(SubscriberTable::kMaxSubscribers + 1u));
	EXPECT_EQ(table.add_subscriber(t1, overflow), Status::NoResources);

	ASSERT_TRUE(table.remove_subscriber(t1, NodeId(1u)));
	ASSERT_EQ(table.add_subscriber(t1, overflow), Status::Ok);
	EXPECT_EQ(table.subscriber_count(t1), SubscriberTable::kMaxSubscribers);
}

TEST(SubscriberTable, RemovePeerClearsAcrossAllTopics) {
	SubscriberTable table{};
	const TopicId t1(1u);
	const TopicId t2(2u);
	const NodeId p1(10u);
	const NodeId p2(20u);

	ASSERT_EQ(table.register_topic(t1), Status::Ok);
	ASSERT_EQ(table.register_topic(t2), Status::Ok);
	ASSERT_EQ(table.add_subscriber(t1, p1), Status::Ok);
	ASSERT_EQ(table.add_subscriber(t1, p2), Status::Ok);
	ASSERT_EQ(table.add_subscriber(t2, p1), Status::Ok);

	table.remove_peer(p1);
	EXPECT_EQ(table.subscriber_count(t1), 1u);
	EXPECT_EQ(table.first_subscriber(t1), p2);
	EXPECT_EQ(table.subscriber_count(t2), 0u);

	table.clear();
	EXPECT_FALSE(table.is_registered(t1));
	EXPECT_FALSE(table.is_registered(t2));
}

#endif // LICOM_ENABLE_SUBSCRIBER_TRACKING
