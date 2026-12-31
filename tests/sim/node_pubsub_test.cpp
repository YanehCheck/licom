#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "licom/node.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"
#include "licom/wire/sections.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;
	using namespace licom::wire;

	// A node together with its transport, storage and received publications.
	struct SimPeer {
		SimPeer(SimNetwork& net, SimClock& clk, SimRandom& rng, std::uint8_t addr)
			: tr(net.add_node(SimNetwork::make_addr(addr))), node(tr, clk, st, rng) {
			node.set_publish_handler(&PubCapture::on_publish, &cap);
		}

		SimStorage st;
		SimTransport& tr;
		licom::Node node;
		PubCapture cap;
	};

	class NodePubSub : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 1u };
		SimNetwork net{ &clk, &rng };

		std::vector<std::unique_ptr<SimPeer>> peers;
		const std::array<std::uint8_t, 4u> data{ 0xDEu, 0xADu, 0xBEu, 0xEFu };

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		// -- Setup --

		SimPeer& spawn(const NodeConfig& cfg) {
			const auto addr = static_cast<std::uint8_t>(peers.size() + 1u);
			peers.push_back(std::make_unique<SimPeer>(net, clk, rng, addr));
			EXPECT_EQ(peers.back()->node.init(cfg), Status::Ok);
			return *peers.back();
		}

		SimPeer& spawn(std::uint16_t id) {
			return spawn(make_quiet_cfg(NodeId(id)));
		}

		// Puts other into self's peer table without any discovery traffic.
		void know(SimPeer& self, SimPeer& other) {
			EXPECT_NE(self.node.state().peers.upsert(other.node.state().self_id, other.tr.address(),
			                                         other.node.state().self_epoch, Capabilities{},
			                                         5000u, clk.now_ms(), false),
			          nullptr);
		}

		// -- Actions --

		Status publish(SimPeer& from, TopicId topic) {
			return from.node.publish(topic,
			                         helpers::Span<const std::uint8_t>(data.data(), data.size()));
		}

		void clear_all_rx() {
			for (auto& p : peers) {
				p->tr.clear_rx();
			}
		}

		// Hand-built SUBSCRIBE, either broadcast or unicast to `to`.
		void inject_subscribe(SimPeer& from, SimPeer& to, bool unicast, std::uint16_t seq,
		                      TopicId topic) {
			std::array<std::uint8_t, 64u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = unicast ? to.node.state().self_id : NodeId::broadcast();
			hdr.sender = from.node.state().self_id;
			hdr.sequence = SequenceNumber(seq);
			hdr.epoch = from.node.state().self_epoch;
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			SubscribeSection sub{};
			sub.topic_id = topic;
			ASSERT_EQ(mb.write_section(sub), Status::Ok);

			const Status sent =
				unicast
					? from.tr.send_unicast(to.tr.address(), mb.written(), Priority::default_value())
					: from.tr.send_broadcast(mb.written(), Priority::default_value());
			ASSERT_EQ(sent, Status::Ok);
		}

		// Sections of the next datagram queued for peer. Spans point into rx_buf.
		std::vector<ParsedSection> next_frame(SimPeer& peer) {
			return licom::test::next_frame(peer.tr, rx_buf, rx_len);
		}

		// -- Expectations --

		// Reads one frame and returns how many SUBSCRIBE sections it holds.
		std::size_t read_subscribes(SimPeer& peer, bool unsubscribe) {
			const auto sections = next_frame(peer);
			for (const auto& sec : sections) {
				const auto* sub = sec.as_subscribe();
				if (sub == nullptr) {
					ADD_FAILURE() << "expected only SUBSCRIBE sections";
					continue;
				}
				EXPECT_EQ(sub->unsubscribe, unsubscribe);
			}
			return sections.size();
		}

		void expect_nack(SimPeer& peer, NackReason reason, std::uint16_t seq) {
			ASSERT_EQ(peer.tr.pending_rx(), 1u);
			const auto sections = next_frame(peer);
			ASSERT_FALSE(sections.empty());
			const auto* ack = sections.front().as_ack();
			ASSERT_NE(ack, nullptr);
			EXPECT_TRUE(ack->nack);
			EXPECT_EQ(ack->reason, reason);
			EXPECT_EQ(ack->seq, SequenceNumber(seq));
		}
	};

	PublishItem make_item(std::uint16_t topic, const std::uint8_t* bytes, std::size_t len) {
		return PublishItem{ TopicId(topic), helpers::Span<const std::uint8_t>(bytes, len) };
	}

	template <std::size_t N>
	helpers::Span<const PublishItem> as_items(const std::array<PublishItem, N>& a) {
		return helpers::Span<const PublishItem>(a.data(), a.size());
	}

} // namespace

TEST_F(NodePubSub, MulticastDeliveryAndLocalFilter) {
	SimPeer& pub = spawn(10u);
	SimPeer& sub = spawn(20u);
	const TopicId topic(42u);

	// Not subscribed: ignored.
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);
	EXPECT_TRUE(sub.cap.items.empty());

	// Subscribed: delivered.
	ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
	EXPECT_TRUE(sub.tr.is_joined(topic));
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);
	ASSERT_EQ(sub.cap.items.size(), 1u);
	EXPECT_EQ(sub.cap.items[0].topic, topic);
	EXPECT_EQ(sub.cap.items[0].sender, NodeId(10u));
	EXPECT_EQ(sub.cap.items[0].payload.size(), data.size());

	// Unsubscribed: no delivery, even on fallback broadcast.
	ASSERT_EQ(sub.node.unsubscribe(topic), Status::Ok);
	EXPECT_FALSE(sub.tr.is_joined(topic));
	net.config().supports_multicast = false;
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);
	EXPECT_EQ(sub.cap.items.size(), 1u);
}

TEST_F(NodePubSub, BroadcastFallbackFiltersLocally) {
	net.config().supports_multicast = false;
	SimPeer& pub = spawn(1u);
	SimPeer& sub1 = spawn(2u);
	SimPeer& sub2 = spawn(3u);
	const TopicId topic(10u);

	ASSERT_EQ(sub1.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(sub1.node.poll(), Status::Ok);
		ASSERT_EQ(sub2.node.poll(), Status::Ok);
	}

	EXPECT_EQ(sub1.cap.items.size(), 1u);
	EXPECT_TRUE(sub2.cap.items.empty());
}

TEST_F(NodePubSub, MultipleSubscribersFanOut) {
	SimPeer& pub = spawn(1u);
	SimPeer& s1 = spawn(2u);
	SimPeer& s2 = spawn(3u);
	SimPeer& s3 = spawn(4u);
	const TopicId topic_a(1u);
	const TopicId topic_b(2u);

	ASSERT_EQ(s1.node.subscribe(topic_a), Status::Ok);
	ASSERT_EQ(s2.node.subscribe(topic_a), Status::Ok);
	ASSERT_EQ(s3.node.subscribe(topic_b), Status::Ok);
	ASSERT_EQ(publish(pub, topic_a), Status::Ok);
	ASSERT_EQ(publish(pub, topic_b), Status::Ok);
	drain(s1.node);	
	drain(s2.node);
	drain(s3.node);

	ASSERT_EQ(s1.cap.items.size(), 1u);
	EXPECT_EQ(s1.cap.items[0].topic, topic_a);
	ASSERT_EQ(s2.cap.items.size(), 1u);
	EXPECT_EQ(s2.cap.items[0].topic, topic_a);
	ASSERT_EQ(s3.cap.items.size(), 1u);
	EXPECT_EQ(s3.cap.items[0].topic, topic_b);
}

TEST_F(NodePubSub, LoopbackPublishIgnored) {
	SimPeer& a = spawn(1u);
	const TopicId topic(40u);

	ASSERT_EQ(a.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(publish(a, topic), Status::Ok);
	ASSERT_EQ(a.node.poll(), Status::Ok);

	EXPECT_TRUE(a.cap.items.empty());
}

TEST_F(NodePubSub, LossyNetworkDuplicatesDeliveredOnce) {
	net.config().dup_rate = 1.0;
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	know(sub, pub);
	const TopicId topic(50u);

	ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);

	EXPECT_EQ(sub.cap.items.size(), 1u);
}

TEST_F(NodePubSub, SingleSubscriberUsesUnicast) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	net.config().supports_multicast = false;
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = false;
	cfg.allow_unicast_publish_to_single_subscriber = true;
	SimPeer& pub = spawn(cfg);
	SimPeer& s1 = spawn(2u);
	SimPeer& s2 = spawn(3u);
	know(pub, s1);
	know(pub, s2);
	const TopicId topic(7u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);

	// Publishes once and checks who received it.
	const auto publish_and_expect = [&](std::size_t at_s1, std::size_t at_s2) {
		ASSERT_EQ(pub.node.poll(), Status::Ok);
		clear_all_rx();
		ASSERT_EQ(publish(pub, topic), Status::Ok);
		EXPECT_EQ(s1.tr.pending_rx(), at_s1);
		EXPECT_EQ(s2.tr.pending_rx(), at_s2);
	};

	ASSERT_EQ(s1.node.subscribe(topic), Status::Ok);
	publish_and_expect(1u, 0u); // one subscriber: unicast

	ASSERT_EQ(s2.node.subscribe(topic), Status::Ok);
	publish_and_expect(1u, 1u); // two: send_topic

	ASSERT_EQ(s2.node.unsubscribe(topic), Status::Ok);
	publish_and_expect(1u, 0u); // back to unicast
#endif
}

TEST_F(NodePubSub, AlwaysUnicastPublishFanOut) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = true;
	SimPeer& pub = spawn(cfg);
	SimPeer& s1 = spawn(2u);
	SimPeer& s2 = spawn(3u);
	SimPeer& other = spawn(4u);
	know(pub, s1);
	know(pub, s2);
	const TopicId topic(8u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);

	// No subscribers: nothing sent.
	const std::size_t tx_before = net.tx_count();
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	EXPECT_EQ(net.tx_count(), tx_before);

	// Two subscribers: unicast to those two only.
	ASSERT_EQ(s1.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(s2.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	clear_all_rx();
	ASSERT_EQ(publish(pub, topic), Status::Ok);
	EXPECT_EQ(s1.tr.pending_rx(), 1u);
	EXPECT_EQ(s2.tr.pending_rx(), 1u);
	EXPECT_EQ(other.tr.pending_rx(), 0u);
#endif
}

TEST_F(NodePubSub, UnicastSubscribeNacksUnregisteredTopic) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	know(pub, sub);
	const TopicId unknown(99u);

	// Broadcast SUBSCRIBE: silently ignored.
	inject_subscribe(sub, pub, false, 1u, unknown);
	sub.tr.clear_rx();
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	EXPECT_EQ(sub.tr.pending_rx(), 0u);

	// Unicast SUBSCRIBE: NACK.
	inject_subscribe(sub, pub, true, 2u, unknown);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	expect_nack(sub, NackReason::not_found(), 2u);
#endif
}

TEST_F(NodePubSub, SubscriberTableFullNacksUnicast) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	SimPeer& pub = spawn(1u);
	SimPeer& extra = spawn(2u);
	know(pub, extra);
	const TopicId topic(11u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);
	for (std::size_t i = 0u; i < config::kMaxSubscribers; ++i) {
		ASSERT_EQ(pub.node.state().subscribers.add_subscriber(
					  topic, NodeId(static_cast<std::uint16_t>(100u + i))),
		          Status::Ok);
	}

	inject_subscribe(extra, pub, false, 1u, topic);
	extra.tr.clear_rx();
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	EXPECT_EQ(extra.tr.pending_rx(), 0u);

	inject_subscribe(extra, pub, true, 2u, topic);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	expect_nack(extra, NackReason::no_resources(), 2u);
	EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), config::kMaxSubscribers);
#endif
}

TEST_F(NodePubSub, ResubscribeOnPeerAppearedAndRestarted) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	net.config().supports_multicast = false;
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	const TopicId topic(15u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
	pub.tr.clear_rx(); // drop the original SUBSCRIBE

	const auto advertise_and_expect_resubscribe = [&] {
		ASSERT_EQ(pub.node.advertise(10u), Status::Ok);
		ASSERT_EQ(sub.node.poll(), Status::Ok);
		ASSERT_EQ(pub.node.poll(), Status::Ok);
		EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), 1u);
	};

	advertise_and_expect_resubscribe(); // appeared

	ASSERT_EQ(pub.node.init(make_quiet_cfg(NodeId(1u))), Status::Ok);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);
	advertise_and_expect_resubscribe(); // restarted

	// With multicast there is no need to resubscribe.
	net.config().supports_multicast = true;
	SimPeer& sub2 = spawn(3u);
	ASSERT_EQ(sub2.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(pub.node.advertise(10u), Status::Ok);
	pub.tr.clear_rx();
	ASSERT_EQ(sub2.node.poll(), Status::Ok);
	EXPECT_EQ(pub.tr.pending_rx(), 0u);
#endif
}

TEST_F(NodePubSub, SubscriberClearedOnLeaveRestartAndTimeout) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = true;
	SimPeer& pub = spawn(cfg);
	SimPeer& sub = spawn(2u);
	const TopicId topic(20u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);

	const auto advertise_and_subscribe = [&](std::uint16_t ttl_s) {
		ASSERT_EQ(sub.node.advertise(ttl_s), Status::Ok);
		ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
		ASSERT_EQ(pub.node.poll(), Status::Ok);
		EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), 1u);
	};

	// Leave.
	advertise_and_subscribe(10u);
	ASSERT_EQ(sub.node.leave(), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), 0u);

	// Restart (epoch bump).
	ASSERT_EQ(sub.node.init(make_quiet_cfg(NodeId(2u))), Status::Ok);
	advertise_and_subscribe(10u);
	ASSERT_EQ(sub.node.init(make_quiet_cfg(NodeId(2u))), Status::Ok);
	ASSERT_EQ(sub.node.advertise(10u), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), 0u);

	// TTL timeout.
	advertise_and_subscribe(1u);
	clk.advance_ms(1001u);
	pub.node.tick();
	EXPECT_EQ(pub.node.state().subscribers.subscriber_count(topic), 0u);
#endif
}

TEST_F(NodePubSub, UnknownSubscriberSkippedInUnicastPublish) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = true;
	SimPeer& pub = spawn(cfg);
	SimPeer& sub = spawn(2u);
	const TopicId topic(21u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);
	ASSERT_EQ(pub.node.state().subscribers.add_subscriber(topic, NodeId(99u)), Status::Ok);
	ASSERT_EQ(pub.node.state().subscribers.add_subscriber(topic, NodeId(2u)), Status::Ok);
	know(pub, sub);

	ASSERT_EQ(publish(pub, topic), Status::Ok);

	EXPECT_EQ(sub.tr.pending_rx(), 1u);
#endif
}

TEST_F(NodePubSub, SingleSubscriberUsesBroadcastWhenUnicastDisabled) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	net.config().supports_multicast = false;
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = false;
	cfg.allow_unicast_publish_to_single_subscriber = false;
	SimPeer& pub = spawn(cfg);
	SimPeer& s1 = spawn(2u);
	SimPeer& other = spawn(3u);
	know(pub, s1);
	const TopicId topic(12u);
	ASSERT_EQ(pub.node.register_served_topic(topic), Status::Ok);

	ASSERT_EQ(s1.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	clear_all_rx();
	ASSERT_EQ(publish(pub, topic), Status::Ok);

	EXPECT_EQ(s1.tr.pending_rx(), 1u);
	EXPECT_EQ(other.tr.pending_rx(), 1u);
#endif
}

TEST_F(NodePubSub, JoinFailureAbortsSubscribe) {
	SimPeer& sub = spawn(1u);
	const TopicId topic(30u);
	const std::size_t tx_before = net.tx_count();

	sub.tr.set_join_status(Status::TransportError);

	EXPECT_EQ(sub.node.subscribe(topic), Status::TransportError);
	EXPECT_EQ(net.tx_count(), tx_before);
	EXPECT_FALSE(sub.node.state().subscriptions.contains(topic));
}

TEST_F(NodePubSub, LocalSubscriptionSetFull) {
	SimPeer& sub = spawn(1u);
	for (std::size_t i = 0u; i < config::kMaxSubscriptions; ++i) {
		ASSERT_EQ(sub.node.subscribe(TopicId(static_cast<std::uint16_t>(i + 1u))), Status::Ok);
	}
	const TopicId overflow(static_cast<std::uint16_t>(config::kMaxSubscriptions + 1u));
	const std::size_t tx_before = net.tx_count();

	EXPECT_EQ(sub.node.subscribe(overflow), Status::NoResources);
	EXPECT_EQ(net.tx_count(), tx_before);
	EXPECT_FALSE(sub.node.state().subscriptions.contains(overflow));
}

TEST_F(NodePubSub, SubscribeAndUnsubscribeMultipleBatched) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	const std::array<TopicId, 3u> topics{ TopicId(101u), TopicId(102u), TopicId(103u) };
	const helpers::Span<const TopicId> topic_span(topics.data(), topics.size());

	// One batched frame, all joined and subscribed.
	ASSERT_EQ(sub.node.subscribe_multiple(topic_span), Status::Ok);
	EXPECT_EQ(pub.tr.pending_rx(), 1u);
	for (TopicId t : topics) {
		EXPECT_TRUE(sub.tr.is_joined(t));
		EXPECT_TRUE(sub.node.state().subscriptions.contains(t));
	}
	EXPECT_EQ(read_subscribes(pub, false), topics.size());

#if LICOM_ENABLE_SUBSCRIBER_TRACKING
	for (TopicId t : topics) {
		ASSERT_EQ(pub.node.register_served_topic(t), Status::Ok);
	}
	know(pub, sub);
	// Send again: reading the frame above removed it from pub's queue.
	ASSERT_EQ(sub.node.subscribe_multiple(topic_span), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	for (TopicId t : topics) {
		EXPECT_EQ(pub.node.state().subscribers.subscriber_count(t), 1u);
	}
#endif

	for (TopicId t : topics) {
		ASSERT_EQ(publish(pub, t), Status::Ok);
	};
	drain(sub.node);
	EXPECT_EQ(sub.cap.items.size(), topics.size());
	drain(pub.node); // drain sub's solicitations

	// One batched frame, all left and removed.
	ASSERT_EQ(sub.node.unsubscribe_multiple(topic_span), Status::Ok);
	EXPECT_EQ(pub.tr.pending_rx(), 1u);
	for (TopicId t : topics) {
		EXPECT_FALSE(sub.tr.is_joined(t));
		EXPECT_FALSE(sub.node.state().subscriptions.contains(t));
	}
	EXPECT_EQ(read_subscribes(pub, true), topics.size());

	// Later publications are filtered out.
	net.config().supports_multicast = false;
	for (TopicId t : topics) {
		ASSERT_EQ(publish(pub, t), Status::Ok);
	}
	drain(sub.node);
	EXPECT_EQ(sub.cap.items.size(), topics.size());
}

TEST_F(NodePubSub, SubscribeAndUnsubscribeMultipleSplitOverMtu) {
	constexpr std::size_t kTopicCount = std::min<std::size_t>(24u, config::kMaxSubscriptions);
	constexpr std::size_t kMtu = 48u; // fits 13 SUBSCRIBE sections
	if (kTopicCount < 14u) {
		GTEST_SKIP() << "LICOM_MAX_SUBSCRIPTIONS too small to force a split at MTU 48";
	}

	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	net.config().max_datagram_size = kMtu;

	std::array<TopicId, kTopicCount> topics{};
	for (std::size_t i = 0u; i < topics.size(); ++i) {
		topics[i] = TopicId(static_cast<std::uint16_t>(1000u + i));
	}
	const helpers::Span<const TopicId> topic_span(topics.data(), topics.size());

	// Checks that pub's queue holds several small frames covering every topic.
	const auto expect_split = [&](bool unsubscribe) {
		EXPECT_GT(pub.tr.pending_rx(), 1u);
		std::size_t total = 0u;
		while (pub.tr.pending_rx() > 0u) {
			const std::size_t count = read_subscribes(pub, unsubscribe);
			ASSERT_GT(count, 0u);
			EXPECT_LE(rx_len, kMtu);
			total += count;
		}
		EXPECT_EQ(total, topics.size());
	};

	ASSERT_EQ(sub.node.subscribe_multiple(topic_span), Status::Ok);
	expect_split(false);

	ASSERT_EQ(sub.node.unsubscribe_multiple(topic_span), Status::Ok);
	expect_split(true);
}

TEST_F(NodePubSub, SubscribeMultipleEdgeCasesAndRollback) {
	SimPeer& sub = spawn(1u);
	auto& subs = sub.node.state().subscriptions;

	// Empty input: BadValue, no TX.
	const std::size_t tx_before_empty = net.tx_count();
	EXPECT_EQ(sub.node.subscribe_multiple(helpers::Span<const TopicId>{}), Status::BadValue);
	EXPECT_EQ(sub.node.unsubscribe_multiple(helpers::Span<const TopicId>{}), Status::BadValue);
	EXPECT_EQ(net.tx_count(), tx_before_empty);

	// Existing and duplicate topics are fine.
	const TopicId existing(500u);
	ASSERT_EQ(sub.node.subscribe(existing), Status::Ok);
	const std::array<TopicId, 3u> dup_batch{ existing, TopicId(501u), TopicId(501u) };
	ASSERT_EQ(sub.node.subscribe_multiple(
				  helpers::Span<const TopicId>(dup_batch.data(), dup_batch.size())),
	          Status::Ok);
	EXPECT_TRUE(subs.contains(existing));
	EXPECT_TRUE(subs.contains(TopicId(501u)));

	// Join failure rolls back only the new topics.
	const std::array<TopicId, 2u> fail_batch{ TopicId(502u), TopicId(503u) };
	const std::size_t tx_before_fail = net.tx_count();
	sub.tr.set_join_status(Status::TransportError);
	EXPECT_EQ(sub.node.subscribe_multiple(
				  helpers::Span<const TopicId>(fail_batch.data(), fail_batch.size())),
	          Status::TransportError);
	EXPECT_EQ(net.tx_count(), tx_before_fail);
	EXPECT_FALSE(subs.contains(TopicId(502u)));
	EXPECT_FALSE(subs.contains(TopicId(503u)));
	EXPECT_TRUE(subs.contains(existing));
	sub.tr.set_join_status(Status::Ok);

	// Capacity overflow rolls back partial insertions before broadcasting.
	licom::Node full_node(sub.tr, clk, sub.st, rng);
	ASSERT_EQ(full_node.init(make_quiet_cfg(NodeId(2u))), Status::Ok);
	for (std::size_t i = 0u; i + 1u < config::kMaxSubscriptions; ++i) {
		ASSERT_EQ(full_node.subscribe(TopicId(static_cast<std::uint16_t>(2000u + i))), Status::Ok);
	}
	const std::array<TopicId, 2u> over_batch{ TopicId(2998u), TopicId(2999u) };
	const std::size_t tx_before_full = net.tx_count();
	EXPECT_EQ(full_node.subscribe_multiple(
				  helpers::Span<const TopicId>(over_batch.data(), over_batch.size())),
	          Status::NoResources);
	EXPECT_EQ(net.tx_count(), tx_before_full);
	EXPECT_FALSE(full_node.state().subscriptions.contains(TopicId(2998u)));
	EXPECT_FALSE(full_node.state().subscriptions.contains(TopicId(2999u)));
}

TEST_F(NodePubSub, PublishItemOverloadDelivers) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	ASSERT_EQ(sub.node.subscribe(TopicId(101u)), Status::Ok);

	ASSERT_EQ(pub.node.publish(make_item(101u, data.data(), data.size())), Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);

	ASSERT_EQ(sub.cap.items.size(), 1u);
	EXPECT_EQ(sub.cap.items[0].topic, TopicId(101u));
}

TEST_F(NodePubSub, PublishMultipleBatchedAndFilteredLocally) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	ASSERT_EQ(sub.node.subscribe(TopicId(101u)), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(103u)), Status::Ok);
	const std::array<PublishItem, 3u> items{ make_item(101u, data.data(), 1u),
		                                     make_item(102u, data.data(), 2u),
		                                     make_item(103u, data.data(), 3u) };
	sub.tr.clear_rx();
	ASSERT_EQ(pub.node.publish_multiple(as_items(items)), Status::Ok);
	EXPECT_EQ(sub.tr.pending_rx(), 1u);
	ASSERT_EQ(sub.node.poll(), Status::Ok);

	ASSERT_EQ(sub.cap.items.size(), 2u); // 102 is not subscribed
	EXPECT_EQ(sub.cap.items[0].topic, TopicId(101u));
	EXPECT_EQ(sub.cap.items[0].payload.size(), 1u);
	EXPECT_EQ(sub.cap.items[1].topic, TopicId(103u));
	EXPECT_EQ(sub.cap.items[1].payload.size(), 3u);
}

TEST_F(NodePubSub, PublishMultipleSplitOverMtu) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	net.config().max_datagram_size = 48u;
	const std::array<std::uint8_t, 10u> pl{};
	// 15 B per section, so two fit after the 8 B header.
	const std::array<PublishItem, 5u> items{ make_item(1u, pl.data(), pl.size()),
		                                     make_item(2u, pl.data(), pl.size()),
		                                     make_item(3u, pl.data(), pl.size()),
		                                     make_item(4u, pl.data(), pl.size()),
		                                     make_item(5u, pl.data(), pl.size()) };

	ASSERT_EQ(pub.node.publish_multiple(as_items(items)), Status::Ok);
	EXPECT_EQ(sub.tr.pending_rx(), 3u);

	std::size_t total = 0u;
	while (sub.tr.pending_rx() > 0u) {
		const auto sections = next_frame(sub);
		ASSERT_FALSE(sections.empty());
		EXPECT_LE(rx_len, 48u);
		for (const auto& sec : sections) {
			ASSERT_EQ(sec.type, SectionType::Publish);
			ASSERT_LT(total, items.size());
			EXPECT_EQ(sec.data.publish.topic_id, items[total].topic); // order kept
			EXPECT_EQ(sec.data.publish.payload.size(), pl.size());
			++total;
		}
	}
	EXPECT_EQ(total, items.size());
}

TEST_F(NodePubSub, PublishMultipleEdgeCases) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	net.config().max_datagram_size = 48u;

	const std::size_t tx_before = net.tx_count();
	EXPECT_EQ(pub.node.publish_multiple(helpers::Span<const PublishItem>{}), Status::BadValue);
	EXPECT_EQ(net.tx_count(), tx_before);

	ASSERT_EQ(sub.node.subscribe(TopicId(1u)), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(2u)), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(3u)), Status::Ok);
	const std::array<std::uint8_t, 36u> pl{};
	// 35 B fills a frame exactly; 36 B can never fit.
	const std::array<PublishItem, 3u> items{ make_item(1u, pl.data(), 1u),
		                                     make_item(2u, pl.data(), 35u),
		                                     make_item(3u, pl.data(), 36u) };
	sub.tr.clear_rx();
	EXPECT_EQ(pub.node.publish_multiple(as_items(items)), Status::BufferFull);
	EXPECT_EQ(sub.tr.pending_rx(), 2u);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(sub.node.poll(), Status::Ok);
	}
	EXPECT_EQ(sub.cap.items.size(), 2u);
}

TEST_F(NodePubSub, PublishMultipleHonoursAlwaysUnicast) {
#if !LICOM_ENABLE_SUBSCRIBER_TRACKING
	GTEST_SKIP() << "needs: LICOM_ENABLE_SUBSCRIBER_TRACKING";
#else
	NodeConfig cfg = make_quiet_cfg(NodeId(1u));
	cfg.always_unicast_publish = true;
	SimPeer& pub = spawn(cfg);
	SimPeer& sub = spawn(2u);
	SimPeer& other = spawn(3u);
	know(pub, sub);
	ASSERT_EQ(pub.node.register_served_topic(TopicId(1u)), Status::Ok);
	ASSERT_EQ(pub.node.register_served_topic(TopicId(2u)), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(1u)), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(2u)), Status::Ok);
	ASSERT_EQ(pub.node.poll(), Status::Ok);
	clear_all_rx();

	const std::array<PublishItem, 2u> items{ make_item(1u, data.data(), 1u),
		                                     make_item(2u, data.data(), 1u) };
	ASSERT_EQ(pub.node.publish_multiple(as_items(items)), Status::Ok);

	EXPECT_EQ(sub.tr.pending_rx(), 2u); // unbatched
	EXPECT_EQ(other.tr.pending_rx(), 0u);
#endif // LICOM_ENABLE_SUBSCRIBER_TRACKING
}

TEST_F(NodePubSub, TopicTableRoutesWithFallback) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	int hits = 0;
	const std::array<licom::state::TopicEntry, 1u> table{
		{ { TopicId(101u),
		    [](helpers::Span<const std::uint8_t>, const PublishRxContext& ctx) {
				++*static_cast<int*>(ctx.user_ctx);
			},
		    &hits } }
	};
	sub.node.set_topic_handlers({ table.data(), table.size() });
	ASSERT_EQ(sub.node.subscribe_topics(), Status::Ok);
	ASSERT_EQ(sub.node.subscribe(TopicId(102u)), Status::Ok); // no table entry

	ASSERT_EQ(publish(pub, TopicId(101u)), Status::Ok);
	ASSERT_EQ(publish(pub, TopicId(102u)), Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(sub.node.poll(), Status::Ok);
	}

	EXPECT_EQ(hits, 1);
	ASSERT_EQ(sub.cap.items.size(), 1u);
	EXPECT_EQ(sub.cap.items[0].topic, TopicId(102u));
}

TEST_F(NodePubSub, LeaveAndReinitDropTopicGroups) {
	SimPeer& sub = spawn(1u);
	const TopicId topic(60u);
	const auto expect_dropped = [&] {
		EXPECT_FALSE(sub.tr.is_joined(topic));
		EXPECT_FALSE(sub.node.state().subscriptions.contains(topic));
	};

	ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(sub.node.init(make_quiet_cfg(NodeId(1u))), Status::Ok);
	expect_dropped();

	ASSERT_EQ(sub.node.subscribe(topic), Status::Ok);
	ASSERT_EQ(sub.node.leave(), Status::Ok);
	expect_dropped();
}

TEST_F(NodePubSub, SingleSubPubUnsubWithAuxData) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	const TopicId topic(77u);
	const std::array<std::uint8_t, 3u> aux{ 0xAAu, 0xBBu, 0xCCu };
	const helpers::Span<const std::uint8_t> aux_span(aux.data(), aux.size());

	ControlOptions ctrl_opts{};
	ctrl_opts.aux_data = aux_span;
	PublishOptions pub_opts{};
	pub_opts.aux_data = aux_span;

	// Helper to assert a frame contains [AuxData(aux), expected_type].
	const auto expect_aux_before = [&](SimPeer& peer, SectionType expected_type) {
		const auto sections = next_frame(peer);
		ASSERT_EQ(sections.size(), 2u);
		ASSERT_EQ(sections[0].type, SectionType::Extension);
		EXPECT_EQ(sections[0].data.extension.vend, VendorExtensionSet(0u));
		EXPECT_EQ(sections[0].data.extension.etype, ExtensionType::aux_data());
		ASSERT_EQ(sections[0].data.extension.payload.size(), aux.size());
		EXPECT_TRUE(std::equal(sections[0].data.extension.payload.begin(),
		                       sections[0].data.extension.payload.end(), aux.begin()));
		EXPECT_EQ(sections[1].type, expected_type);
	};

	// SUBSCRIBE with aux_data
	ASSERT_EQ(sub.node.subscribe(topic, ctrl_opts), Status::Ok);
	expect_aux_before(pub, SectionType::Subscribe);

	// Capture aux_data via topic handler on PUBLISH
	std::vector<std::uint8_t> got_aux;
	const std::array<licom::state::TopicEntry, 1u> table{
		{ { topic,
		    [](helpers::Span<const std::uint8_t>, const PublishRxContext& ctx) {
				if (const auto* s = ctx.modifiers.get_modifier(ExtensionType::aux_data());
		            s != nullptr) {
					static_cast<std::vector<std::uint8_t>*>(ctx.user_ctx)->assign(s->begin(), s->end());
				}
			},
		    &got_aux } }
	};
	sub.node.set_topic_handlers({ table.data(), table.size() });

	ASSERT_EQ(pub.node.publish(topic, helpers::Span<const std::uint8_t>(data.data(), data.size()),
	                           pub_opts),
	          Status::Ok);
	ASSERT_EQ(sub.node.poll(), Status::Ok);
	ASSERT_EQ(got_aux.size(), aux.size());
	EXPECT_TRUE(std::equal(got_aux.begin(), got_aux.end(), aux.begin()));

	// UNSUBSCRIBE with aux_data
	pub.tr.clear_rx();
	ASSERT_EQ(sub.node.unsubscribe(topic, ctrl_opts), Status::Ok);
	expect_aux_before(pub, SectionType::Subscribe);
}

TEST_F(NodePubSub, MultipleSubPubUnsubWithAuxData) {
	SimPeer& pub = spawn(1u);
	SimPeer& sub = spawn(2u);
	const std::array<TopicId, 2u> topics{ TopicId(81u), TopicId(82u) };
	const helpers::Span<const TopicId> topic_span(topics.data(), topics.size());
	const std::array<std::uint8_t, 2u> aux{ 0x12u, 0x34u };
	const helpers::Span<const std::uint8_t> aux_span(aux.data(), aux.size());

	ControlOptions ctrl_opts{};
	ctrl_opts.aux_data = aux_span;
	PublishOptions pub_opts{};
	pub_opts.aux_data = aux_span;

	// Helper to assert a batched frame alternates [AuxData, expected_type] N times.
	const auto expect_batched_aux = [&](SimPeer& peer, SectionType expected_type,
	                                    std::size_t count) {
		const auto sections = next_frame(peer);
		ASSERT_EQ(sections.size(), count * 2u);
		for (std::size_t i = 0u; i < count; ++i) {
			const auto& ext_sec = sections[i * 2u];
			ASSERT_EQ(ext_sec.type, SectionType::Extension);
			EXPECT_EQ(ext_sec.data.extension.etype, ExtensionType::aux_data());
			ASSERT_EQ(ext_sec.data.extension.payload.size(), aux.size());
			EXPECT_TRUE(std::equal(ext_sec.data.extension.payload.begin(),
			                       ext_sec.data.extension.payload.end(), aux.begin()));
			EXPECT_EQ(sections[i * 2u + 1u].type, expected_type);
		}
	};

	// subscribe_multiple with aux_data
	ASSERT_EQ(sub.node.subscribe_multiple(topic_span, ctrl_opts), Status::Ok);
	expect_batched_aux(pub, SectionType::Subscribe, topics.size());

	// publish_multiple with aux_data
	sub.tr.clear_rx();
	const std::array<PublishItem, 2u> items{ make_item(81u, data.data(), 2u),
		                                     make_item(82u, data.data(), 2u) };
	ASSERT_EQ(pub.node.publish_multiple(as_items(items), pub_opts), Status::Ok);
	expect_batched_aux(sub, SectionType::Publish, items.size());

	// unsubscribe_multiple with aux_data
	pub.tr.clear_rx();
	ASSERT_EQ(sub.node.unsubscribe_multiple(topic_span, ctrl_opts), Status::Ok);
	expect_batched_aux(pub, SectionType::Subscribe, topics.size());
}
