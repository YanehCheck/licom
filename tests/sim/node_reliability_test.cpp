#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

#include "licom/node.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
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

TEST(NodeReliability, BackoffMaxRetriesAndLossRecovery) {
	SimClock clk(0xFFFFFFA0u);
	SimRandom rng(33u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	struct FailureCapture {
		std::size_t count = 0u;
		NodeId last_dest{};
		SequenceNumber last_seq{};
		std::optional<NackReason> last_reason{};

		static void on_fail(NodeId dest, SequenceNumber seq, std::optional<NackReason> reason,
		                    void* ctx) {
			auto* self = static_cast<FailureCapture*>(ctx);
			++self->count;
			self->last_dest = dest;
			self->last_seq = seq;
			self->last_reason = reason;
		}
	} fail_cap;
	a.set_delivery_failure_handler(&FailureCapture::on_fail, &fail_cap);

	PubCapture pub_cap;
	b.set_publish_handler(&PubCapture::on_publish, &pub_cap);
	ASSERT_EQ(b.subscribe(TopicId(7u)), Status::Ok);
	tr_a.clear_rx();
	tr_b.clear_rx();

	auto make_reliable_pub = [&](SequenceNumber seq, std::vector<std::uint8_t>& out) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(2u);
		hdr.sender = NodeId(1u);
		hdr.sequence = seq;
		hdr.epoch = a.state().self_epoch;
		hdr.ack_requested = true;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		PublishSection pub{};
		pub.topic_id = TopicId(7u);
		const std::array<std::uint8_t, 1u> pl{ 0x55u };
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		out.assign(mb.written().data(), mb.written().data() + mb.written().size());
	};

	// Reject broadcast dest and unassigned self_id.
	std::vector<std::uint8_t> frame;
	make_reliable_pub(SequenceNumber(1u), frame);
	EXPECT_EQ(a.send_reliable_unicast(NodeId::broadcast(), tr_b.address(), SequenceNumber(1u),
	                                  helpers::Span<const std::uint8_t>(frame.data(), frame.size()),
	                                  Priority::default_value()),
	          Status::BadValue);

	{
		SimStorage st_unassigned;
		auto& tr_u = net.add_node(SimNetwork::make_addr(3u));
		licom::Node unassigned(tr_u, clk, st_unassigned, rng);
		ASSERT_EQ(unassigned.init(NodeId::broadcast()), Status::Ok); // 0xFFFF
		EXPECT_EQ(unassigned.send_reliable_unicast(
					  NodeId(2u), tr_b.address(), SequenceNumber(1u),
					  helpers::Span<const std::uint8_t>(frame.data(), frame.size()),
					  Priority::default_value()),
		          Status::BadValue);
	}

	// Drop 2, 3rd succeeds.
	net.drop_next(2u);
	ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), SequenceNumber(1u),
	                                  helpers::Span<const std::uint8_t>(frame.data(), frame.size()),
	                                  Priority::default_value()),
	          Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);
	EXPECT_EQ(tr_b.pending_rx(), 0u);

	// RTO 100ms (drop), 200ms (deliver).
	clk.advance_ms(100u);
	a.tick();
	EXPECT_EQ(tr_b.pending_rx(), 0u);

	clk.advance_ms(200u);
	a.tick();
	EXPECT_EQ(tr_b.pending_rx(), 1u);

	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(pub_cap.items.size(), 1u);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 0u);

	// Drop all 5 -> backoff then fail.
	make_reliable_pub(SequenceNumber(2u), frame);
	net.drop_next(5u);
	ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), SequenceNumber(2u),
	                                  helpers::Span<const std::uint8_t>(frame.data(), frame.size()),
	                                  Priority::default_value()),
	          Status::Ok);

	for (const std::uint32_t rto : { 100u, 200u, 400u, 800u }) {
		clk.advance_ms(rto);
		a.tick();
		EXPECT_EQ(a.state().inflight.size(), 1u);
		EXPECT_EQ(fail_cap.count, 0u);
	}
	// 5th RTO (1000ms cap) -> fail callback.
	clk.advance_ms(1000u);
	a.tick();
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 1u);
	EXPECT_EQ(fail_cap.last_dest, NodeId(2u));
	EXPECT_EQ(fail_cap.last_seq, SequenceNumber(2u));
	EXPECT_FALSE(fail_cap.last_reason.has_value());
}

TEST(NodeReliability, PermanentNackAbortsTransientRetries) {
	SimClock clk;
	SimRandom rng(44u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	struct FailureCapture {
		std::size_t count = 0u;
		std::optional<NackReason> last_reason{};
		static void on_fail(NodeId, SequenceNumber, std::optional<NackReason> reason, void* ctx) {
			auto* self = static_cast<FailureCapture*>(ctx);
			++self->count;
			self->last_reason = reason;
		}
	} fail_cap;
	a.set_delivery_failure_handler(&FailureCapture::on_fail, &fail_cap);

	auto send_dummy_reliable = [&](SequenceNumber seq) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(2u);
		hdr.sender = NodeId(1u);
		hdr.sequence = seq;
		hdr.epoch = a.state().self_epoch;
		hdr.ack_requested = true;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), seq, mb.written(),
		                                  Priority::default_value()),
		          Status::Ok);
	};

	auto inject_ack = [&](SequenceNumber seq, bool is_nack, NackReason reason) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(1u);
		hdr.sender = NodeId(2u);
		hdr.sequence = b.state().allocate_seq();
		hdr.epoch = b.state().self_epoch;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AckSection ack{};
		ack.nack = is_nack;
		ack.reason = reason;
		ack.seq = seq;
		ASSERT_EQ(mb.write_section(ack), Status::Ok);
		ASSERT_EQ(tr_b.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	// Transient NACK keeps entry.
	send_dummy_reliable(SequenceNumber(10u));
	tr_b.clear_rx();
	inject_ack(SequenceNumber(10u), true, NackReason::busy());
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);
	EXPECT_EQ(fail_cap.count, 0u);

	inject_ack(SequenceNumber(10u), false, NackReason::unspecified());
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 0u);

	// Permanent NACK aborts immediately.
	send_dummy_reliable(SequenceNumber(11u));
	tr_b.clear_rx();
	inject_ack(SequenceNumber(11u), true, NackReason::bad_args());
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 1u);
	ASSERT_TRUE(fail_cap.last_reason.has_value());
	EXPECT_EQ(*fail_cap.last_reason, NackReason::bad_args());
}

TEST(NodeReliability, InflightOverflowAndUnknownAckIgnored) {
	SimClock clk;
	SimRandom rng(103u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	auto send_dummy_reliable = [&](SequenceNumber seq) -> Status {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(2u);
		hdr.sender = NodeId(1u);
		hdr.sequence = seq;
		hdr.epoch = a.state().self_epoch;
		hdr.ack_requested = true;
		if (mb.write_header(hdr) != Status::Ok) {
			return Status::BufferFull;
		}
		return a.send_reliable_unicast(NodeId(2u), tr_b.address(), seq, mb.written(),
		                               Priority::default_value());
	};

	// Fill up to LICOM_MAX_INFLIGHT.
	for (std::size_t i = 0u; i < LICOM_MAX_INFLIGHT; ++i) {
		ASSERT_EQ(send_dummy_reliable(SequenceNumber(static_cast<std::uint16_t>(i + 1u))),
		          Status::Ok);
	}
	EXPECT_EQ(a.state().inflight.size(), LICOM_MAX_INFLIGHT);

	// Overflow -> NoResources.
	EXPECT_EQ(
		send_dummy_reliable(SequenceNumber(static_cast<std::uint16_t>(LICOM_MAX_INFLIGHT + 1u))),
		Status::NoResources);
	EXPECT_EQ(a.state().inflight.size(), LICOM_MAX_INFLIGHT);

	// Unknown ACK ignored.
	std::array<std::uint8_t, 32u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId(1u);
	hdr.sender = NodeId(2u);
	hdr.sequence = b.state().allocate_seq();
	hdr.epoch = b.state().self_epoch;
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	AckSection ack{};
	ack.nack = false;
	ack.seq = SequenceNumber(0xBEEFu);
	ASSERT_EQ(mb.write_section(ack), Status::Ok);
	ASSERT_EQ(tr_b.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
	          Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), LICOM_MAX_INFLIGHT);
}

TEST(NodeReliability, NackReasonMatrix) {
	SimClock clk;
	SimRandom rng(104u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	struct FailureCapture {
		std::size_t count = 0u;
		std::optional<NackReason> last_reason{};
		static void on_fail(NodeId, SequenceNumber, std::optional<NackReason> reason, void* ctx) {
			auto* self = static_cast<FailureCapture*>(ctx);
			++self->count;
			self->last_reason = reason;
		}
	} fail_cap;
	a.set_delivery_failure_handler(&FailureCapture::on_fail, &fail_cap);

	auto send_dummy = [&](SequenceNumber seq) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(2u);
		hdr.sender = NodeId(1u);
		hdr.sequence = seq;
		hdr.epoch = a.state().self_epoch;
		hdr.ack_requested = true;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), seq, mb.written(),
		                                  Priority::default_value()),
		          Status::Ok);
		tr_b.clear_rx();
	};

	auto inject_ack = [&](SequenceNumber seq, bool is_nack, NackReason reason) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(1u);
		hdr.sender = NodeId(2u);
		hdr.sequence = b.state().allocate_seq();
		hdr.epoch = b.state().self_epoch;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AckSection ack{};
		ack.nack = is_nack;
		ack.reason = reason;
		ack.seq = seq;
		ASSERT_EQ(mb.write_section(ack), Status::Ok);
		ASSERT_EQ(tr_b.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	const std::array<NackReason, 8u> permanent_reasons{
		NackReason::malformed(),    NackReason::bad_section(), NackReason::bad_value(),
		NackReason::unsupported(),  NackReason::too_large(),   NackReason::not_found(),
		NackReason::unauthorized(), NackReason::bad_args(),
	};
	std::uint16_t seq = 1u;
	for (const NackReason reason : permanent_reasons) {
		const std::size_t before = fail_cap.count;
		send_dummy(SequenceNumber(seq));
		inject_ack(SequenceNumber(seq), true, reason);
		ASSERT_EQ(a.poll(), Status::Ok);
		EXPECT_EQ(a.state().inflight.size(), 0u);
		EXPECT_EQ(fail_cap.count, before + 1u);
		ASSERT_TRUE(fail_cap.last_reason.has_value());
		EXPECT_EQ(*fail_cap.last_reason, reason);
		++seq;
	}

	const std::array<NackReason, 3u> transient_reasons{
		NackReason::no_resources(),
		NackReason::busy(),
		NackReason::gateway(),
	};
	for (const NackReason reason : transient_reasons) {
		const std::size_t before = fail_cap.count;
		send_dummy(SequenceNumber(seq));
		inject_ack(SequenceNumber(seq), true, reason);
		ASSERT_EQ(a.poll(), Status::Ok);
		EXPECT_EQ(a.state().inflight.size(), 1u);
		EXPECT_EQ(fail_cap.count, before);

		// Clear before next iteration.
		inject_ack(SequenceNumber(seq), false, NackReason::unspecified());
		ASSERT_EQ(a.poll(), Status::Ok);
		EXPECT_EQ(a.state().inflight.size(), 0u);
		++seq;
	}
}

TEST(NodeReliability, AckFromWrongSenderIgnored) {
	SimClock clk;
	SimRandom rng(106u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);
	ASSERT_EQ(c.init(NodeId(3u)), Status::Ok);

	std::array<std::uint8_t, 32u> frame{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(frame.data(), frame.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId(2u);
	hdr.sender = NodeId(1u);
	hdr.sequence = SequenceNumber(42u);
	hdr.epoch = a.state().self_epoch;
	hdr.ack_requested = true;
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	ASSERT_EQ(a.send_reliable_unicast(NodeId(2u), tr_b.address(), SequenceNumber(42u), mb.written(),
	                                  Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(a.state().inflight.size(), 1u);

	// Spoofed ACK from C.
	std::array<std::uint8_t, 32u> ack_buf{};
	MessageBuilder ab(helpers::Span<std::uint8_t>(ack_buf.data(), ack_buf.size()));
	CommonHeader ahdr{};
	ahdr.destination = NodeId(1u);
	ahdr.sender = NodeId(3u);
	ahdr.sequence = c.state().allocate_seq();
	ahdr.epoch = c.state().self_epoch;
	ASSERT_EQ(ab.write_header(ahdr), Status::Ok);
	AckSection ack{};
	ack.nack = false;
	ack.seq = SequenceNumber(42u);
	ASSERT_EQ(ab.write_section(ack), Status::Ok);
	ASSERT_EQ(tr_c.send_unicast(tr_a.address(), ab.written(), Priority::default_value()),
	          Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u); // Must still be inflight.
}

TEST(NodeReliability, OutOfOrderAcksClearMatchingEntries) {
	SimClock clk;
	SimRandom rng(107u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);
	ASSERT_EQ(c.init(NodeId(3u)), Status::Ok);

	auto send_rel = [&](NodeId dest, const state::LinkAddress& addr, SequenceNumber seq) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = dest;
		hdr.sender = NodeId(1u);
		hdr.sequence = seq;
		hdr.epoch = a.state().self_epoch;
		hdr.ack_requested = true;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		ASSERT_EQ(a.send_reliable_unicast(dest, addr, seq, mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	auto send_ack = [&](licom::Node& from, SimTransport& tr_from, SequenceNumber seq) {
		std::array<std::uint8_t, 32u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(1u);
		hdr.sender = from.state().self_id;
		hdr.sequence = from.state().allocate_seq();
		hdr.epoch = from.state().self_epoch;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AckSection ack{};
		ack.nack = false;
		ack.seq = seq;
		ASSERT_EQ(mb.write_section(ack), Status::Ok);
		ASSERT_EQ(tr_from.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	// Two to B, one to C.
	send_rel(NodeId(2u), tr_b.address(), SequenceNumber(10u));
	send_rel(NodeId(2u), tr_b.address(), SequenceNumber(11u));
	send_rel(NodeId(3u), tr_c.address(), SequenceNumber(10u)); // same seq, different peer
	EXPECT_EQ(a.state().inflight.size(), 3u);

	// ACK C:10.
	send_ack(c, tr_c, SequenceNumber(10u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 2u);

	// ACK B:11.
	send_ack(b, tr_b, SequenceNumber(11u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);

	// ACK B:10.
	send_ack(b, tr_b, SequenceNumber(10u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
}
