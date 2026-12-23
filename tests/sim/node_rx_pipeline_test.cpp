#include <gtest/gtest.h>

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
} // namespace

TEST(NodeRxPipeline, DupSuppressionEpochRestartAndStaleDrop) {
	SimClock clk;
	SimRandom rng(55u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(1u)), Status::Ok);

	auto send_pub_raw = [&](std::uint16_t seq, std::uint8_t epoch, bool has_sec = false) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId(1u);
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
		pub.topic_id = TopicId(1u);
		const std::array<std::uint8_t, 1u> pl{ 0x01u };
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		ASSERT_EQ(tr_a.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	};

	// Seed peer A in B's peer table.
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(10u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);

	// Dup 5 dropped; OOO 4 accepted.
	send_pub_raw(5u, 10u);
	send_pub_raw(5u, 10u);
	send_pub_raw(4u, 10u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 2u);

	// Stale epoch dropped.
	send_pub_raw(1u, 9u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 2u);

	// New epoch resets dup_window.
	send_pub_raw(5u, 11u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 3u);

	// Secured msg ignored, dup_window untouched.
	send_pub_raw(6u, 11u, true);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 3u);

	// Plaintext seq 6 still accepted.
	send_pub_raw(6u, 11u, false);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 4u);
}

TEST(NodeRxPipeline, DestinationFilterAndReliableReAck) {
	SimClock clk;
	SimRandom rng(77u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(5u)), Status::Ok);
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(1u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);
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
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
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

	std::array<std::uint8_t, 64u> rx_buf{};
	std::size_t rx_len = 0u;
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

TEST(NodeRxPipeline, BadSectionDropsAndNacksOnlyUnicast) {
	SimClock clk;
	SimRandom rng(88u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(5u)), Status::Ok);
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(1u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);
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
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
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

	std::array<std::uint8_t, 64u> rx_buf{};
	std::size_t rx_len = 0u;
	state::LinkAddress rx_src{};
	ASSERT_EQ(
		tr_a.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView nack_view{};
	ASSERT_EQ(
		MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), nack_view),
		Status::Ok);
	SectionIterator it(nack_view.sections);
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_ack(), nullptr);
	EXPECT_TRUE(sec.as_ack()->nack);
	EXPECT_EQ(sec.as_ack()->reason, NackReason::bad_section());
	EXPECT_EQ(sec.as_ack()->seq, SequenceNumber(21u));
}

TEST(NodeRxPipeline, MalformedEnvelopeAndLoopbackIgnored) {
	SimClock clk;
	SimRandom rng(101u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	licom::Node a(tr_a, clk, st_a, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);

	PubCapture cap;
	a.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(a.subscribe(TopicId(3u)), Status::Ok);
	tr_a.clear_rx();

	// Malformed envelope dropped.
	const std::array<std::uint8_t, 2u> garbage{ 0xFFu, 0x01u };
	ASSERT_EQ(tr_a.send_unicast(tr_a.address(),
	                            helpers::Span<const std::uint8_t>(garbage.data(), garbage.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
	EXPECT_EQ(tr_a.pending_rx(), 0u);

	// Loopback ignored.
	const std::array<std::uint8_t, 1u> pl{ 0xABu };
	ASSERT_EQ(a.publish(TopicId(3u), helpers::Span<const std::uint8_t>(pl.data(), pl.size())),
	          Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_TRUE(cap.items.empty());
}

TEST(NodeRxPipeline, EpochDeltasAndVolatileOnlyPeer) {
	SimClock clk;
	SimRandom rng(102u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(1u)), Status::Ok);

	auto send_pub_raw = [&](NodeId sender, std::uint16_t seq, std::uint8_t epoch) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = sender;
		hdr.sequence = SequenceNumber(seq);
		hdr.epoch = RestartEpoch(epoch);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		PublishSection pub{};
		pub.topic_id = TopicId(1u);
		const std::array<std::uint8_t, 1u> pl{ 0x01u };
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		ASSERT_EQ(tr_a.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	};

	// Non-volatile peer at epoch 10.
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(10u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);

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
	ASSERT_NE(b.state().peers.upsert(NodeId(3u), tr_a.address(), RestartEpoch(10u), vol_caps, 5000u,
	                                 clk.now_ms(), false),
	          nullptr);

	send_pub_raw(NodeId(3u), 7u, 10u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 3u);

	// delta=255 accepted for volatile_only.
	send_pub_raw(NodeId(3u), 7u, 9u);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 4u);
}

TEST(NodeRxPipeline, DupWindowSequenceWraparound) {
	SimClock clk;
	SimRandom rng(105u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(1u)), Status::Ok);
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(1u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);

	auto send_pub_raw = [&](std::uint16_t seq) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId(1u);
		hdr.sequence = SequenceNumber(seq);
		hdr.epoch = RestartEpoch(1u);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		PublishSection pub{};
		pub.topic_id = TopicId(1u);
		const std::array<std::uint8_t, 1u> pl{ 0x01u };
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		ASSERT_EQ(tr_a.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	};

	// Wrap 0xFFFF -> 0x0000.
	send_pub_raw(0xFFFEu);
	send_pub_raw(0xFFFFu);
	send_pub_raw(0x0000u);
	send_pub_raw(0x0001u);
	// Dup dropped; OOO accepted.
	send_pub_raw(0xFFFFu);
	send_pub_raw(0xFFFDu);

	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 5u);
}

TEST(NodeRxPipeline, PeerRestartWhileInflight) {
	SimClock clk;
	SimRandom rng(108u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(4u)), Status::Ok);
	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), RestartEpoch(5u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);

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
	std::array<std::uint8_t, 64u> pub_buf{};
	MessageBuilder pb(helpers::Span<std::uint8_t>(pub_buf.data(), pub_buf.size()));
	CommonHeader phdr{};
	phdr.destination = NodeId::broadcast();
	phdr.sender = NodeId(1u);
	phdr.sequence = SequenceNumber(1u);
	phdr.epoch = RestartEpoch(6u);
	ASSERT_EQ(pb.write_header(phdr), Status::Ok);
	PublishSection pub{};
	pub.topic_id = TopicId(4u);
	const std::array<std::uint8_t, 1u> pl{ 0x77u };
	pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
	ASSERT_EQ(pb.write_section(pub), Status::Ok);
	ASSERT_EQ(tr_a.send_broadcast(pb.written(), Priority::default_value()), Status::Ok);

	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(cap.items.size(), 1u);
	// A's inflight entry is unaffected until ACK/timeout.
	EXPECT_EQ(a.state().inflight.size(), 1u);
}

TEST(NodeRxPipeline, ReorderDupDelayExactlyOnce) {
	SimClock clk;
	SimRandom rng(109u);
	SimNetwork net(&clk, &rng);
	net.config().dup_rate = 0.5;
	net.config().reverse_reorder = true;
	net.config().min_delay_ms = 0u;
	net.config().max_delay_ms = 20u;

	SimStorage st_a, st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	PubCapture cap;
	b.set_publish_handler(&PubCapture::on_publish, &cap);
	ASSERT_EQ(b.subscribe(TopicId(9u)), Status::Ok);

	ASSERT_NE(b.state().peers.upsert(NodeId(1u), tr_a.address(), a.state().self_epoch,
	                                 Capabilities{}, 5000u, clk.now_ms(), false),
	          nullptr);

	const std::size_t count = 8u;
	for (std::size_t i = 0u; i < count; ++i) {
		const std::array<std::uint8_t, 1u> pl{ static_cast<std::uint8_t>(i) };
		ASSERT_EQ(a.publish(TopicId(9u), helpers::Span<const std::uint8_t>(pl.data(), pl.size())),
		          Status::Ok);
	}

	// Drain after max_delay_ms.
	clk.advance_ms(50u);
	ASSERT_EQ(b.poll(), Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);

	EXPECT_EQ(cap.items.size(), count);
}
