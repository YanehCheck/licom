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
	};

	class NodeReliability : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 33u };
		SimNetwork net{ &clk, &rng };

		SimStorage st_a;
		SimStorage st_b;
		SimTransport& tr_a = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& tr_b = net.add_node(SimNetwork::make_addr(2u));

		licom::Node a{ tr_a, clk, st_a, rng };
		licom::Node b{ tr_b, clk, st_b, rng };
		FailureCapture fail_cap;

		void init_pair() {
			ASSERT_EQ(a.init(make_quiet_cfg(NodeId(1u))), Status::Ok);
			ASSERT_EQ(b.init(make_quiet_cfg(NodeId(2u))), Status::Ok);
			a.set_delivery_failure_handler(&FailureCapture::on_fail, &fail_cap);
		}

		Status send_dummy_reliable(NodeId dest, const state::LinkAddress& addr,
		                           SequenceNumber seq) {
			std::array<std::uint8_t, 32u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = dest;
			hdr.sender = NodeId(1u);
			hdr.sequence = seq;
			hdr.epoch = a.state().self_epoch;
			hdr.ack_requested = true;
			if (mb.write_header(hdr) != Status::Ok) {
				return Status::BufferFull;
			}
			return a.send_reliable_unicast(dest, addr, seq, mb.written(),
			                               Priority::default_value());
		}

		Status send_dummy_reliable(SequenceNumber seq) {
			return send_dummy_reliable(NodeId(2u), tr_b.address(), seq);
		}

		void inject_ack(licom::Node& from, SimTransport& tr_from, SequenceNumber seq,
		                bool is_nack = false, NackReason reason = NackReason::unspecified()) {
			std::array<std::uint8_t, 32u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = NodeId(1u);
			hdr.sender = from.state().self_id;
			hdr.sequence = from.state().allocate_seq();
			hdr.epoch = from.state().self_epoch;
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			AckSection ack{};
			ack.nack = is_nack;
			ack.reason = reason;
			ack.seq = seq;
			ASSERT_EQ(mb.write_section(ack), Status::Ok);
			ASSERT_EQ(tr_from.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
			          Status::Ok);
		}
	};

} // namespace

TEST_F(NodeReliability, BackoffMaxRetriesAndLossRecovery) {
	clk.set_ms(0xFFFFFFA0u);
	ASSERT_NO_FATAL_FAILURE(init_pair());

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
		pub.payload = as_bytes(pl);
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

TEST_F(NodeReliability, PermanentNackAbortsTransientRetries) {
	ASSERT_NO_FATAL_FAILURE(init_pair());

	// Transient NACK keeps entry.
	ASSERT_EQ(send_dummy_reliable(SequenceNumber(10u)), Status::Ok);
	tr_b.clear_rx();
	inject_ack(b, tr_b, SequenceNumber(10u), true, NackReason::busy());
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);
	EXPECT_EQ(fail_cap.count, 0u);

	inject_ack(b, tr_b, SequenceNumber(10u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 0u);

	// Permanent NACK aborts immediately.
	ASSERT_EQ(send_dummy_reliable(SequenceNumber(11u)), Status::Ok);
	tr_b.clear_rx();
	inject_ack(b, tr_b, SequenceNumber(11u), true, NackReason::bad_args());
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
	EXPECT_EQ(fail_cap.count, 1u);
	ASSERT_TRUE(fail_cap.last_reason.has_value());
	EXPECT_EQ(*fail_cap.last_reason, NackReason::bad_args());
}

TEST_F(NodeReliability, InflightOverflowAndUnknownAckIgnored) {
	ASSERT_NO_FATAL_FAILURE(init_pair());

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
	inject_ack(b, tr_b, SequenceNumber(0xBEEFu));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), LICOM_MAX_INFLIGHT);
}

TEST_F(NodeReliability, NackReasonMatrix) {
	ASSERT_NO_FATAL_FAILURE(init_pair());

	const std::array<NackReason, 8u> permanent_reasons{
		NackReason::malformed(),    NackReason::bad_section(), NackReason::bad_value(),
		NackReason::unsupported(),  NackReason::too_large(),   NackReason::not_found(),
		NackReason::unauthorized(), NackReason::bad_args(),
	};
	std::uint16_t seq = 1u;
	for (const NackReason reason : permanent_reasons) {
		const std::size_t before = fail_cap.count;
		ASSERT_EQ(send_dummy_reliable(SequenceNumber(seq)), Status::Ok);
		tr_b.clear_rx();
		inject_ack(b, tr_b, SequenceNumber(seq), true, reason);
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
		ASSERT_EQ(send_dummy_reliable(SequenceNumber(seq)), Status::Ok);
		tr_b.clear_rx();
		inject_ack(b, tr_b, SequenceNumber(seq), true, reason);
		ASSERT_EQ(a.poll(), Status::Ok);
		EXPECT_EQ(a.state().inflight.size(), 1u);
		EXPECT_EQ(fail_cap.count, before);

		// Clear before next iteration.
		inject_ack(b, tr_b, SequenceNumber(seq));
		ASSERT_EQ(a.poll(), Status::Ok);
		EXPECT_EQ(a.state().inflight.size(), 0u);
		++seq;
	}
}

TEST_F(NodeReliability, AckFromWrongSenderIgnored) {
	ASSERT_NO_FATAL_FAILURE(init_pair());

	SimStorage st_c;
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));
	licom::Node c(tr_c, clk, st_c, rng);
	ASSERT_EQ(c.init(NodeId(3u)), Status::Ok);

	ASSERT_EQ(send_dummy_reliable(SequenceNumber(42u)), Status::Ok);
	ASSERT_EQ(a.state().inflight.size(), 1u);

	// Spoofed ACK from C.
	inject_ack(c, tr_c, SequenceNumber(42u));

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u); // Must still be inflight.
}

TEST_F(NodeReliability, OutOfOrderAcksClearMatchingEntries) {
	ASSERT_NO_FATAL_FAILURE(init_pair());

	SimStorage st_c;
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));
	licom::Node c(tr_c, clk, st_c, rng);
	ASSERT_EQ(c.init(NodeId(3u)), Status::Ok);

	// Two to B, one to C.
	ASSERT_EQ(send_dummy_reliable(NodeId(2u), tr_b.address(), SequenceNumber(10u)), Status::Ok);
	ASSERT_EQ(send_dummy_reliable(NodeId(2u), tr_b.address(), SequenceNumber(11u)), Status::Ok);
	ASSERT_EQ(send_dummy_reliable(NodeId(3u), tr_c.address(), SequenceNumber(10u)),
	          Status::Ok); // same seq, different peer
	EXPECT_EQ(a.state().inflight.size(), 3u);

	// ACK C:10.
	inject_ack(c, tr_c, SequenceNumber(10u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 2u);

	// ACK B:11.
	inject_ack(b, tr_b, SequenceNumber(11u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 1u);

	// ACK B:10.
	inject_ack(b, tr_b, SequenceNumber(10u));
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().inflight.size(), 0u);
}
