#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "licom/node.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/security.hpp"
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

	class NodeRxPipeline : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 55u };
		SimNetwork net{ &clk, &rng };

		SimStorage st_a;
		SimStorage st_b;
		SimTransport& tr_a = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& tr_b = net.add_node(SimNetwork::make_addr(2u));

		licom::Node a{ tr_a, clk, st_a, rng };
		licom::Node b{ tr_b, clk, st_b, rng };
		PubCapture cap;

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		void init_pair(TopicId topic = TopicId(1u)) {
			ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
			ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);
			b.set_publish_handler(&PubCapture::on_publish, &cap);
			ASSERT_EQ(b.subscribe(topic), Status::Ok);
		}

		void seed_peer(NodeId id, RestartEpoch epoch = RestartEpoch(1u), Capabilities caps = {}) {
			ASSERT_NE(b.state().peers.upsert(id, tr_a.address(), epoch, caps, 5000u, clk.now_ms(),
			                                 false),
			          nullptr);
		}

		void send_pub_raw(NodeId sender, std::uint16_t seq, std::uint8_t epoch,
		                  TopicId topic = TopicId(1u), bool has_sec = false) {
			std::array<std::uint8_t, 64u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = NodeId::broadcast();
			hdr.sender = sender;
			hdr.sequence = SequenceNumber(seq);
			hdr.epoch = RestartEpoch(epoch);
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			if (has_sec) {
				SecuritySection sec{};
				sec.suite = SecuritySuite::crc32_integrity();
				sec.key_id = 1u;
				sec.crypto_seq = CryptoSequence(1u);
				ASSERT_EQ(mb.write_section(sec), Status::Ok);
			}
			PublishSection pub{};
			pub.topic_id = topic;
			const std::array<std::uint8_t, 1u> pl{ 0x01u };
			pub.payload = as_bytes(pl);
			ASSERT_EQ(mb.write_section(pub), Status::Ok);
			ASSERT_EQ(tr_a.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
		}

		std::vector<ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}
	};

} // namespace
TEST_F(NodeRxPipeline, DupSuppressionEpochRestartAndStaleDrop) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(1u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(10u)));

	auto drain_b = [&]() {
		while (tr_b.pending_rx() > 0u) {
			ASSERT_EQ(b.poll(), Status::Ok);
		}
		for (std::size_t i = 0u; i < config::kRxQueueSlots; ++i) {
			ASSERT_EQ(b.poll(), Status::Ok);
		}
	};

	// Dup 5 dropped; OOO 4 accepted.
	send_pub_raw(NodeId(1u), 5u, 10u);
	send_pub_raw(NodeId(1u), 5u, 10u);
	send_pub_raw(NodeId(1u), 4u, 10u);
	drain_b();
	EXPECT_EQ(cap.items.size(), 2u);

	// Stale epoch dropped.
	send_pub_raw(NodeId(1u), 1u, 9u);
	drain_b();
	EXPECT_EQ(cap.items.size(), 2u);

	// New epoch resets dup_window.
	send_pub_raw(NodeId(1u), 5u, 11u);
	drain_b();
	EXPECT_EQ(cap.items.size(), 3u);

	// Secured msg ignored, dup_window untouched.
	send_pub_raw(NodeId(1u), 6u, 11u, TopicId(1u), true);
	drain_b();
	EXPECT_EQ(cap.items.size(), 3u);

	// Plaintext seq 6 still accepted.
	send_pub_raw(NodeId(1u), 6u, 11u, TopicId(1u), false);
	drain_b();
	EXPECT_EQ(cap.items.size(), 4u);
}
TEST_F(NodeRxPipeline, DestinationFilterAndReliableReAck) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(5u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(1u)));
	tr_a.clear_rx();

	auto send_unicast_pub = [&](NodeId dest, std::uint16_t seq, bool ack_req) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = dest;
		hdr.sender = NodeId(1u);
		hdr.sequence = SequenceNumber(seq);
		hdr.epoch = RestartEpoch(1u);
		hdr.ack_requested = ack_req;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);

		PublishSection pub{};
		pub.topic_id = TopicId(5u);
		const std::array<std::uint8_t, 1u> pl{ 0x42u };
		pub.payload = as_bytes(pl);
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		ASSERT_EQ(tr_a.send_unicast(tr_b.address(), mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	// Wrong dest filtered.
	send_unicast_pub(NodeId(99u), 10u, true);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
	EXPECT_EQ(tr_a.pending_rx(), 0u);

	// Reliable unicast dispatches + ACKs.
	send_unicast_pub(NodeId(2u), 10u, true);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 1u);
	ASSERT_EQ(tr_a.pending_rx(), 1u);

	state::LinkAddress rx_src{};
	ASSERT_EQ(
		tr_a.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView ack_view{};
	ASSERT_EQ(
		MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), ack_view),
		Status::Ok);
	EXPECT_FALSE(ack_view.header.ack_requested);
	EXPECT_EQ(ack_view.header.destination, NodeId(1u));
	SectionIterator it(ack_view.sections);
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_ack(), nullptr);
	EXPECT_FALSE(sec.as_ack()->nack);
	EXPECT_EQ(sec.as_ack()->seq, SequenceNumber(10u));

	// Dup reliable re-ACKs only.
	send_unicast_pub(NodeId(2u), 10u, true);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 1u);
	EXPECT_EQ(tr_a.pending_rx(), 1u);
}

TEST_F(NodeRxPipeline, BadSectionDropsAndNacksOnlyUnicast) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(5u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(1u)));
	tr_a.clear_rx();

	auto make_bad_msg = [&](NodeId dest, std::uint16_t seq, std::vector<std::uint8_t>& out) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = dest;
		hdr.sender = NodeId(1u);
		hdr.sequence = SequenceNumber(seq);
		hdr.epoch = RestartEpoch(1u);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);

		PublishSection pub{};
		pub.topic_id = TopicId(5u);
		const std::array<std::uint8_t, 1u> pl{ 0x99u };
		pub.payload = as_bytes(pl);
		ASSERT_EQ(mb.write_section(pub), Status::Ok);

		out.assign(mb.written().data(), mb.written().data() + mb.written().size());
		out.push_back(0x90u); // Reserved section type 0x9
	};

	// Bad broadcast: drop, no NACK.
	std::vector<std::uint8_t> bad_bcast;
	make_bad_msg(NodeId::broadcast(), 20u, bad_bcast);
	ASSERT_EQ(
		tr_a.send_broadcast(helpers::Span<const std::uint8_t>(bad_bcast.data(), bad_bcast.size()),
	                        Priority::default_value()),
		Status::Ok);
	tr_a.clear_rx(); // ignore own broadcast loopback
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
	EXPECT_EQ(tr_a.pending_rx(), 0u);

	// Bad unicast: drop + NACK(BadSection).
	std::vector<std::uint8_t> bad_ucast;
	make_bad_msg(NodeId(2u), 21u, bad_ucast);
	ASSERT_EQ(
		tr_a.send_unicast(tr_b.address(),
	                      helpers::Span<const std::uint8_t>(bad_ucast.data(), bad_ucast.size()),
	                      Priority::default_value()),
		Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
	ASSERT_EQ(tr_a.pending_rx(), 1u);

	const auto sections = next_frame(tr_a);
	ASSERT_FALSE(sections.empty());
	const auto* ack = sections[0].as_ack();
	ASSERT_NE(ack, nullptr);
	EXPECT_TRUE(ack->nack);
	EXPECT_EQ(ack->reason, NackReason::bad_section());
	EXPECT_EQ(ack->seq, SequenceNumber(21u));
}

TEST_F(NodeRxPipeline, MalformedEnvelopeAndLoopbackIgnored) {
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	a.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(a.subscribe(TopicId(3u)), Status::Ok);
	tr_a.clear_rx();

	// Malformed envelope dropped.
	const std::array<std::uint8_t, 2u> garbage{ 0xFFu, 0x01u };
	ASSERT_EQ(tr_a.send_unicast(tr_a.address(), as_bytes(garbage), Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
	EXPECT_EQ(tr_a.pending_rx(), 0u);

	// Loopback ignored.
	const std::array<std::uint8_t, 1u> pl{ 0xABu };
	ASSERT_EQ(a.publish(TopicId(3u), as_bytes(pl)), Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
}

TEST_F(NodeRxPipeline, EpochDeltasAndVolatileOnlyPeer) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(1u)));

	// Non-volatile peer at epoch 10.
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(10u)));

	send_pub_raw(NodeId(1u), 5u, 10u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 1u);

	// delta = 128 (10 + 128 = 138) -> stale drop.
	send_pub_raw(NodeId(1u), 5u, 138u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 1u);

	// delta = 127 (10 + 127 = 137) -> restart, resets dup_window and accepts seq 5.
	send_pub_raw(NodeId(1u), 5u, 137u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 2u);

	// volatile_only: any delta is a restart.
	Capabilities vol_caps{};
	vol_caps.volatile_only = true;
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(3u), RestartEpoch(10u), vol_caps));

	send_pub_raw(NodeId(3u), 7u, 10u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 3u);

	// delta=255 accepted for volatile_only.
	send_pub_raw(NodeId(3u), 7u, 9u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 4u);
}

TEST_F(NodeRxPipeline, DupWindowSequenceWraparound) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(1u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(1u)));

	// Wrap 0xFFFF -> 0x0000.
	send_pub_raw(NodeId(1u), 0xFFFEu, 1u);
	send_pub_raw(NodeId(1u), 0xFFFFu, 1u);
	send_pub_raw(NodeId(1u), 0x0000u, 1u);
	send_pub_raw(NodeId(1u), 0x0001u, 1u);
	// Dup dropped; OOO accepted.
	send_pub_raw(NodeId(1u), 0xFFFFu, 1u);
	send_pub_raw(NodeId(1u), 0xFFFDu, 1u);

	drain(b);
	EXPECT_EQ(cap.items.size(), 5u);
}

TEST_F(NodeRxPipeline, PeerRestartWhileInflight) {
	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(4u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), RestartEpoch(5u)));

	auto drain_b = [&]() {
		while (tr_b.pending_rx() > 0u) {
			ASSERT_EQ(b.poll(), Status::Ok);
		}
		for (std::size_t i = 0u; i < config::kRxQueueSlots; ++i) {
			ASSERT_EQ(b.poll(), Status::Ok);
		}
	};

	// Node A puts a reliable unicast in flight to B.
	std::array<std::uint8_t, 32u> rel_buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(rel_buf.data(), rel_buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId(2u);
	hdr.sender = NodeId(1u);
	hdr.sequence = SequenceNumber(1u);
	hdr.epoch = RestartEpoch(5u);
	hdr.ack_requested = true;
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), SequenceNumber(1u), mb.written(),
	                                  Priority::default_value()),
	          Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);

	// Node B receives a message from A at restarted epoch 6 with same seq=1.
	send_pub_raw(NodeId(1u), 1u, 6u, TopicId(4u));

	drain_b();
	EXPECT_EQ(cap.items.size(), 1u);
	// A's inflight entry is unaffected until ACK/timeout.
	EXPECT_EQ(a.state().inflight.size(), 1u);
}

TEST_F(NodeRxPipeline, ReorderDupDelayExactlyOnce) {
	net.config().dup_rate = 0.5;
	net.config().reverse_reorder = true;
	net.config().min_delay_ms = 0u;
	net.config().max_delay_ms = 20u;

	ASSERT_NO_FATAL_FAILURE(init_pair(TopicId(9u)));
	ASSERT_NO_FATAL_FAILURE(seed_peer(NodeId(1u), a.state().self_epoch));

	const std::size_t count = (config::kRxEvictOnFull && config::kRxQueueSlots > 0u)
			? std::min<std::size_t>(8u, config::kRxQueueSlots - config::kRxRealtimeReserved)
	                              : 8u;
	for (std::size_t i = 0u; i < count; ++i) {
		const std::array<std::uint8_t, 1u> pl{ static_cast<std::uint8_t>(i) };
		ASSERT_EQ(a.publish(TopicId(9u), as_bytes(pl)), Status::Ok);
	}

	// Drain after max_delay_ms.
	clk.advance_ms(50u);
	drain(a);
	drain(b);

	EXPECT_EQ(cap.items.size(), count);
}
