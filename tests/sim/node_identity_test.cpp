#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <initializer_list>
#include <utility>
#include <vector>

#include "licom/node.hpp"
#include "licom/types/base.hpp"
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

	struct FailCap {
		NodeFailure reason = NodeFailure::IdAssignmentFailed;
		std::size_t count = 0u;

		static void on_fail(NodeFailure r, void* ctx) {
			auto* s = static_cast<FailCap*>(ctx);
			s->reason = r;
			++s->count;
		}
	};

	class NodeIdentity : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 201u };
		SimNetwork net{ &clk, &rng };

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		static HardwareId make_hw(std::uint8_t b0, std::uint8_t b1, std::uint8_t b2,
		                          std::uint8_t b3) {
			HardwareId hw{};
			const std::array<std::uint8_t, 4u> raw{ b0, b1, b2, b3 };
			EXPECT_TRUE(hw.assign(as_bytes(raw)));
			return hw;
		}

		static HardwareId make_hw(std::uint8_t last_byte) {
			return make_hw(0x01u, 0x00u, 0x00u, last_byte);
		}

		static NodeConfig make_static_cfg(NodeId id, const HardwareId& hw) {
			NodeConfig cfg = make_quiet_cfg(id);
			cfg.hardware_id = hw;
			return cfg;
		}

		static NodeConfig make_fast_dynamic_cfg(const HardwareId& hw, bool quiet = true) {
			NodeConfig cfg{};
			cfg.node_id = NodeId::solicitation();
			cfg.hardware_id = hw;
			cfg.startup_jitter_max_ms = 0u;
			cfg.probe_interval_min_ms = 50u;
			cfg.probe_interval_max_ms = 50u;
			cfg.solicit_on_startup = false;
			if (quiet) {
				cfg.startup_adv_count = 0u;
			}
			return cfg;
		}

		static void send_broadcast_adv(SimTransport& tr, NodeId sender,
		                               helpers::Span<const std::uint8_t> hw, std::uint8_t ver = 1u) {
			std::array<std::uint8_t, 64u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = NodeId::broadcast();
			hdr.sender = sender;
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			AdvertisementSection adv{};
			adv.ver = ver;
			adv.ttl = 10u;
			adv.ttl_in_seconds = true;
			adv.payload = hw;
			ASSERT_EQ(mb.write_section(adv), Status::Ok);
			ASSERT_EQ(tr.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
		}

		static void send_broadcast_probe(SimTransport& tr, NodeId target,
		                                 helpers::Span<const std::uint8_t> hw) {
			std::array<std::uint8_t, 64u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = NodeId::broadcast();
			hdr.sender = NodeId::solicitation();
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			SolicitationSection sol{};
			sol.probe = true;
			sol.target_id = target;
			sol.payload = hw;
			ASSERT_EQ(mb.write_section(sol), Status::Ok);
			ASSERT_EQ(tr.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
		}

		void step_all(std::initializer_list<licom::Node*> nodes, int steps,
		              std::uint32_t step_ms = 50u) {
			for (int i = 0; i < steps; ++i) {
				clk.advance_ms(step_ms);
				for (licom::Node* n : nodes) {
					n->tick();
				}
				for (licom::Node* n : nodes) {
					ASSERT_EQ(n->poll(), Status::Ok);
				}
			}
		}

		std::vector<ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}
	};

} // namespace

TEST_F(NodeIdentity, DynamicIdProbesAndAdvertisesOnStartup) {
	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);

	ASSERT_EQ(b.init(make_quiet_cfg(NodeId(2u))), Status::Ok);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId::solicitation(); // dynamic
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);
	EXPECT_TRUE(a.state().self_id.is_broadcast());

	// Startup jitter + 3 probes (up to 500 ms).
	step_all({ &a, &b }, 12);

	EXPECT_EQ(a.identity_state(), IdentityState::Active);
	EXPECT_TRUE(a.state().self_id.is_dynamic());

	// B discovers A via startup ADV.
	const state::PeerEntry* peer_a = b.state().peers.find(a.state().self_id);
	ASSERT_NE(peer_a, nullptr);
}

TEST_F(NodeIdentity, ProbingYieldsToLowerHwIdAndBacksOff) {
	rng = SimRandom(202u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	const HardwareId hw_high = make_hw(0x02u, 0x00u, 0x00u, 0x01u);
	const HardwareId hw_low = make_hw(0x01u, 0x00u, 0x00u, 0x01u);

	licom::Node a(tr_a, clk, st_a, rng);
	FailCap fail_cap{};
	fail_cap.reason = NodeFailure::IdCollision;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_cap);

	NodeConfig cfg_a = make_fast_dynamic_cfg(hw_high, false);
	cfg_a.max_probe_attempts = 2u;
	cfg_a.probe_backoff_ms = 200u;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	// Probe 1.
	a.tick();
	const auto s1 = next_frame(tr_b);
	ASSERT_FALSE(s1.empty());
	ASSERT_NE(s1[0].as_solicitation(), nullptr);
	const NodeId cand1 = s1[0].as_solicitation()->target_id;

	// Competing probe with lower hw_id forces abandon.
	send_broadcast_probe(tr_b, cand1, hw_low.view());
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(a.poll(), Status::Ok);
	}
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);

	// Probe 2 claimed via ADV -> exceeds max_probe_attempts.
	a.tick();
	tr_b.clear_rx();
	clk.advance_ms(50u);
	a.tick();
	const auto s2 = next_frame(tr_b);
	ASSERT_FALSE(s2.empty());
	ASSERT_NE(s2[0].as_solicitation(), nullptr);
	const NodeId cand2 = s2[0].as_solicitation()->target_id;

	send_broadcast_adv(tr_b, cand2, hw_low.view());
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(a.poll(), Status::Ok);
	}
	EXPECT_EQ(a.identity_state(), IdentityState::ProbeBackoff);
	EXPECT_EQ(fail_cap.count, 1u);
	EXPECT_EQ(fail_cap.reason, NodeFailure::IdAssignmentFailed);
}

TEST_F(NodeIdentity, StaticCollisionHaltsHigherHwId) {
	rng = SimRandom(203u);

	SimStorage st_low;
	SimStorage st_high;
	auto& tr_low = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_high = net.add_node(SimNetwork::make_addr(2u));

	const HardwareId hw_low = make_hw(0x01u, 0x02u, 0x03u, 0x04u);
	const HardwareId hw_high = make_hw(0x01u, 0x02u, 0x03u, 0x05u);

	licom::Node n_low(tr_low, clk, st_low, rng);
	licom::Node n_high(tr_high, clk, st_high, rng);

	FailCap fail_low, fail_high;
	n_low.set_node_failure_handler(&FailCap::on_fail, &fail_low);
	n_high.set_node_failure_handler(&FailCap::on_fail, &fail_high);

	const NodeConfig cfg_low = make_static_cfg(NodeId(0x0010u), hw_low);
	const NodeConfig cfg_high = make_static_cfg(NodeId(0x0010u), hw_high);

	ASSERT_EQ(n_low.init(cfg_low), Status::Ok);
	ASSERT_EQ(n_high.init(cfg_high), Status::Ok);

	ASSERT_EQ(n_low.advertise(10u), Status::Ok);
	ASSERT_EQ(n_high.poll(), Status::Ok);
	EXPECT_EQ(n_high.identity_state(), IdentityState::Halted);
	EXPECT_EQ(fail_high.count, 1u);
	EXPECT_EQ(fail_high.reason, NodeFailure::IdCollision);

	tr_high.clear_rx();
	ASSERT_EQ(n_low.init(cfg_low), Status::Ok);
	send_broadcast_adv(tr_high, NodeId(0x0010u), hw_high.view());
	ASSERT_EQ(n_low.poll(), Status::Ok);
	EXPECT_EQ(n_low.identity_state(), IdentityState::Active);
	EXPECT_EQ(fail_low.count, 0u);
	EXPECT_GE(tr_high.pending_rx(), 1u);
}

TEST_F(NodeIdentity, DynamicCollisionYieldsAndReprobes) {
	rng = SimRandom(205u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	const HardwareId hw_high = make_hw(0x02u, 0x00u, 0x00u, 0x02u);
	const HardwareId hw_low = make_hw(0x01u, 0x00u, 0x00u, 0x01u);

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a = make_quiet_cfg(NodeId::solicitation());
	cfg_a.hardware_id = hw_high;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	// Probe until Active.
	step_all({ &a }, 12);
	ASSERT_EQ(a.identity_state(), IdentityState::Active);
	const NodeId claimed_id = a.state().self_id;
	ASSERT_TRUE(claimed_id.is_dynamic());

	// Lower hw_id ADV forces yield + re-probe.
	send_broadcast_adv(tr_b, claimed_id, hw_low.view());

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);
	EXPECT_TRUE(a.state().self_id.is_broadcast());
}

TEST_F(NodeIdentity, ConflictingProbeAdvertisesAndBadVersionIgnored) {
	rng = SimRandom(206u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	ASSERT_EQ(a.init(make_quiet_cfg(NodeId(0xB100u))), Status::Ok);
	tr_b.clear_rx();

	const HardwareId hw_other = make_hw(0xAAu, 0xBBu, 0xCCu, 0xDDu);

	// ver=2 ADV ignored.
	send_broadcast_adv(tr_b, NodeId(0x0042u), hw_other.view(), 2u);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().peers.find(NodeId(0x0042u)), nullptr);

	// Conflicting probe answered with ADV.
	send_broadcast_probe(tr_b, NodeId(0xB100u), hw_other.view());
	tr_b.clear_rx();
	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_GE(tr_b.pending_rx(), 1u);

	state::LinkAddress rx_src{};
	ASSERT_EQ(
		tr_b.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView view{};
	ASSERT_EQ(MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), view),
	          Status::Ok);
	SectionIterator it(view.sections);
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_advertisement(), nullptr);
	EXPECT_EQ(view.header.sender, NodeId(0xB100u));
}

TEST_F(NodeIdentity, BroadcastSolicitationTriggersJitteredReply) {
	rng = SimRandom(207u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a = make_quiet_cfg(NodeId(10u));
	cfg_a.startup_jitter_max_ms = 50u;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	tr_b.clear_rx();

	// Broadcast solicitation from unassigned sender.
	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId::broadcast();
	hdr.sender = NodeId::solicitation();
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	SolicitationSection sol{};
	sol.probe = false;
	sol.target_id = NodeId::broadcast();
	ASSERT_EQ(mb.write_section(sol), Status::Ok);
	ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);

	tr_b.clear_rx();
	ASSERT_EQ(a.poll(), Status::Ok);

	// Past max jitter.
	clk.advance_ms(60u);
	a.tick();

	ASSERT_GE(tr_b.pending_rx(), 1u);
	state::LinkAddress rx_src{};
	ASSERT_EQ(
		tr_b.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView view{};
	ASSERT_EQ(MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), view),
	          Status::Ok);
	EXPECT_TRUE(view.header.destination.is_broadcast());
	SectionIterator it(view.sections);
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_advertisement(), nullptr);
}

TEST_F(NodeIdentity, UnknownSenderRestartAndLinkAddrUpdate) {
	rng = SimRandom(208u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_b_new = net.add_node(SimNetwork::make_addr(9u));

	licom::Node a(tr_a, clk, st_a, rng);
	std::vector<std::pair<NodeId, PeerEvent>> events_a;
	a.set_peer_event_handler(
		[](NodeId id, PeerEvent ev, void* ctx) {
			static_cast<std::vector<std::pair<NodeId, PeerEvent>>*>(ctx)->emplace_back(id, ev);
		},
		&events_a);

	ASSERT_EQ(a.init(make_quiet_cfg(NodeId(1u))), Status::Ok);

	auto send_pub_from = [&](SimTransport& src, std::uint16_t seq, std::uint8_t epoch) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId(2u);
		hdr.sequence = SequenceNumber(seq);
		hdr.epoch = RestartEpoch(epoch);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		PublishSection pub{};
		pub.topic_id = TopicId(1u);
		const std::array<std::uint8_t, 1u> pl{ 0x01u };
		pub.payload = as_bytes(pl);
		ASSERT_EQ(mb.write_section(pub), Status::Ok);
		ASSERT_EQ(src.send_unicast(tr_a.address(), mb.written(), Priority::default_value()),
		          Status::Ok);
	};

	// Unknown sender -> solicit.
	tr_b.clear_rx();
	send_pub_from(tr_b, 1u, 10u);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_GE(tr_b.pending_rx(), 1u);

	// Seed peer 2 at epoch 10, old link address.
	ASSERT_NE(a.state().peers.upsert(NodeId(2u), tr_b.address(), RestartEpoch(10u), Capabilities{},
	                                 5000u, clk.now_ms(), false),
	          nullptr);

	// New link addr updates peer.
	send_pub_from(tr_b_new, 2u, 10u);
	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_NE(a.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_EQ(a.state().peers.find(NodeId(2u))->addr, tr_b_new.address());

	// Epoch bump -> Restarted + unicast solicit.
	tr_b_new.clear_rx();
	send_pub_from(tr_b_new, 1u, 11u);
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_GE(tr_b_new.pending_rx(), 1u);
	ASSERT_FALSE(events_a.empty());
	EXPECT_EQ(events_a.back().second, PeerEvent::Restarted);
}

// Note: caller must ensure unique HardwareIds.
TEST_F(NodeIdentity, SameHwIdTreatedAsLoopback) {
	rng = SimRandom(601u);

	SimStorage st_a, st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	// Same HardwareId and static NodeId.
	const HardwareId same_hw = make_hw(0xDEu, 0xADu, 0xBEu, 0xEFu);

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);

	FailCap fail_a, fail_b;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);
	b.set_node_failure_handler(&FailCap::on_fail, &fail_b);

	ASSERT_EQ(a.init(make_static_cfg(NodeId(0x0020u), same_hw)), Status::Ok);
	ASSERT_EQ(b.init(make_static_cfg(NodeId(0x0020u), same_hw)), Status::Ok);

	// Matching hw_id ignored as loopback.
	ASSERT_EQ(a.advertise(10u), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(b.identity_state(), IdentityState::Active);
	EXPECT_EQ(fail_b.count, 0u);
}

TEST_F(NodeIdentity, StaticCollisionEmptyHwIdHalts) {
	rng = SimRandom(602u);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	const HardwareId hw_a = make_hw(0x01u, 0x02u, 0x03u, 0x04u);

	licom::Node a(tr_a, clk, st_a, rng);
	FailCap fail_a;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);

	ASSERT_EQ(a.init(make_static_cfg(NodeId(0x0030u), hw_a)), Status::Ok);

	// ADV claiming A's ID with empty hw_id.
	send_broadcast_adv(tr_b, NodeId(0x0030u), helpers::Span<const std::uint8_t>{});

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Halted);
	EXPECT_EQ(fail_a.count, 1u);
	EXPECT_EQ(fail_a.reason, NodeFailure::IdCollision);
}

TEST_F(NodeIdentity, PartitionMergeHaltsCollidingStaticPairs) {
	rng = SimRandom(701u);

	SimStorage st_a, st_b, st_c, st_d;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));
	auto& tr_d = net.add_node(SimNetwork::make_addr(4u));

	const HardwareId hw_a = make_hw(0x01u);
	const HardwareId hw_b = make_hw(0x02u);
	const HardwareId hw_c = make_hw(0x03u);
	const HardwareId hw_d = make_hw(0x04u);

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);
	licom::Node d(tr_d, clk, st_d, rng);

	FailCap fail_a, fail_b, fail_c, fail_d;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);
	b.set_node_failure_handler(&FailCap::on_fail, &fail_b);
	c.set_node_failure_handler(&FailCap::on_fail, &fail_c);
	d.set_node_failure_handler(&FailCap::on_fail, &fail_d);

	ASSERT_EQ(a.init(make_static_cfg(NodeId(0x0010u), hw_a)), Status::Ok);
	ASSERT_EQ(b.init(make_static_cfg(NodeId(0x0020u), hw_b)), Status::Ok);
	ASSERT_EQ(c.init(make_static_cfg(NodeId(0x0010u), hw_c)), Status::Ok);
	ASSERT_EQ(d.init(make_static_cfg(NodeId(0x0020u), hw_d)), Status::Ok);

	ASSERT_EQ(a.advertise(10u), Status::Ok);
	ASSERT_EQ(b.advertise(10u), Status::Ok);
	ASSERT_EQ(c.advertise(10u), Status::Ok);
	ASSERT_EQ(d.advertise(10u), Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	ASSERT_EQ(c.poll(), Status::Ok);
	ASSERT_EQ(d.poll(), Status::Ok);

	EXPECT_EQ(a.identity_state(), IdentityState::Active);
	EXPECT_EQ(b.identity_state(), IdentityState::Active);
	EXPECT_EQ(fail_a.count, 0u);
	EXPECT_EQ(fail_b.count, 0u);

	EXPECT_EQ(c.identity_state(), IdentityState::Halted);
	EXPECT_EQ(d.identity_state(), IdentityState::Halted);
	EXPECT_EQ(fail_c.count, 1u);
	EXPECT_EQ(fail_c.reason, NodeFailure::IdCollision);
	EXPECT_EQ(fail_d.count, 1u);
	EXPECT_EQ(fail_d.reason, NodeFailure::IdCollision);
}

TEST_F(NodeIdentity, PartitionMergeReprobesCollidingDynamicPairs) {
	rng = SimRandom(702u);

	SimStorage st_a, st_b, st_c, st_d;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));
	auto& tr_d = net.add_node(SimNetwork::make_addr(4u));

	// Same RNG seeds per pair force collisions.
	SimRandom rng_a(111u);
	SimRandom rng_b(222u);
	SimRandom rng_c(111u);
	SimRandom rng_d(222u);

	const HardwareId hw_a = make_hw(0x01u); // < C
	const HardwareId hw_b = make_hw(0x02u); // < D
	const HardwareId hw_c = make_hw(0x03u);
	const HardwareId hw_d = make_hw(0x04u);

	licom::Node a(tr_a, clk, st_a, rng_a);
	licom::Node b(tr_b, clk, st_b, rng_b);
	licom::Node c(tr_c, clk, st_c, rng_c);
	licom::Node d(tr_d, clk, st_d, rng_d);

	ASSERT_EQ(a.init(make_fast_dynamic_cfg(hw_a)), Status::Ok);
	ASSERT_EQ(b.init(make_fast_dynamic_cfg(hw_b)), Status::Ok);
	ASSERT_EQ(c.init(make_fast_dynamic_cfg(hw_c)), Status::Ok);
	ASSERT_EQ(d.init(make_fast_dynamic_cfg(hw_d)), Status::Ok);

	// Probe isolated so pairs collide.
	for (int i = 0; i < 6; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		d.tick();
	}
	tr_a.clear_rx();
	tr_b.clear_rx();
	tr_c.clear_rx();
	tr_d.clear_rx();

	ASSERT_EQ(a.identity_state(), IdentityState::Active);
	ASSERT_EQ(b.identity_state(), IdentityState::Active);
	ASSERT_EQ(c.identity_state(), IdentityState::Active);
	ASSERT_EQ(d.identity_state(), IdentityState::Active);

	const NodeId init_a = a.state().self_id;
	const NodeId init_b = b.state().self_id;
	ASSERT_EQ(init_a, c.state().self_id);
	ASSERT_EQ(init_b, d.state().self_id);
	ASSERT_NE(init_a, init_b);

	// Merge via ADV; C/D yield and re-probe.
	ASSERT_EQ(a.advertise(10u), Status::Ok);
	ASSERT_EQ(b.advertise(10u), Status::Ok);
	ASSERT_EQ(c.advertise(10u), Status::Ok);
	ASSERT_EQ(d.advertise(10u), Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	ASSERT_EQ(c.poll(), Status::Ok);
	ASSERT_EQ(d.poll(), Status::Ok);

	EXPECT_EQ(a.identity_state(), IdentityState::Active);
	EXPECT_EQ(b.identity_state(), IdentityState::Active);
	EXPECT_EQ(c.identity_state(), IdentityState::Probing);
	EXPECT_EQ(d.identity_state(), IdentityState::Probing);

	// Re-probe to unique IDs.
	step_all({ &a, &b, &c, &d }, 20);

	EXPECT_EQ(a.state().self_id, init_a);
	EXPECT_EQ(b.state().self_id, init_b);
	ASSERT_EQ(c.identity_state(), IdentityState::Active);
	ASSERT_EQ(d.identity_state(), IdentityState::Active);

	const NodeId id_c = c.state().self_id;
	const NodeId id_d = d.state().self_id;
	EXPECT_TRUE(id_c.is_dynamic());
	EXPECT_TRUE(id_d.is_dynamic());
	EXPECT_NE(id_c, init_a);
	EXPECT_NE(id_c, init_b);
	EXPECT_NE(id_d, init_a);
	EXPECT_NE(id_d, init_b);
	EXPECT_NE(id_c, id_d);
}

TEST_F(NodeIdentity, ThreeNodeDynamicContentionResolvesUnique) {
	rng = SimRandom(401u);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	// Same RNG seeds force initial collision.
	SimRandom rng_a(777u);
	SimRandom rng_b(777u);
	SimRandom rng_c(777u);

	const HardwareId hw_a = make_hw(0x01u); // lowest
	const HardwareId hw_b = make_hw(0x02u); // middle
	const HardwareId hw_c = make_hw(0x03u); // highest

	licom::Node a(tr_a, clk, st_a, rng_a);
	licom::Node b(tr_b, clk, st_b, rng_b);
	licom::Node c(tr_c, clk, st_c, rng_c);

	ASSERT_EQ(a.init(make_fast_dynamic_cfg(hw_a, false)), Status::Ok);
	ASSERT_EQ(b.init(make_fast_dynamic_cfg(hw_b, false)), Status::Ok);
	ASSERT_EQ(c.init(make_fast_dynamic_cfg(hw_c, false)), Status::Ok);

	// Probe, resolve, advertise.
	step_all({ &a, &b, &c }, 40);

	// Converge to unique dynamic IDs.
	ASSERT_EQ(a.identity_state(), IdentityState::Active);
	ASSERT_EQ(b.identity_state(), IdentityState::Active);
	ASSERT_EQ(c.identity_state(), IdentityState::Active);

	const NodeId id_a = a.state().self_id;
	const NodeId id_b = b.state().self_id;
	const NodeId id_c = c.state().self_id;
	EXPECT_TRUE(id_a.is_dynamic());
	EXPECT_TRUE(id_b.is_dynamic());
	EXPECT_TRUE(id_c.is_dynamic());
	EXPECT_NE(id_a, id_b);
	EXPECT_NE(id_a, id_c);
	EXPECT_NE(id_b, id_c);

	// Full mesh, no self-entry.
	EXPECT_EQ(a.state().peers.find(id_a), nullptr);
	EXPECT_NE(a.state().peers.find(id_b), nullptr);
	EXPECT_NE(a.state().peers.find(id_c), nullptr);

	EXPECT_EQ(b.state().peers.find(id_b), nullptr);
	EXPECT_NE(b.state().peers.find(id_a), nullptr);
	EXPECT_NE(b.state().peers.find(id_c), nullptr);

	EXPECT_EQ(c.state().peers.find(id_c), nullptr);
	EXPECT_NE(c.state().peers.find(id_a), nullptr);
	EXPECT_NE(c.state().peers.find(id_b), nullptr);
}

TEST_F(NodeIdentity, FourNodeMixedStaticDynamicDiscovery) {
	rng = SimRandom(501u);

	SimStorage st_s1, st_s2, st_d1, st_d2;
	auto& tr_s1 = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_s2 = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_d1 = net.add_node(SimNetwork::make_addr(3u));
	auto& tr_d2 = net.add_node(SimNetwork::make_addr(4u));

	SimRandom rng_s1(1u), rng_s2(2u), rng_d1(3u), rng_d2(4u);

	licom::Node s1(tr_s1, clk, st_s1, rng_s1);
	licom::Node s2(tr_s2, clk, st_s2, rng_s2);
	licom::Node d1(tr_d1, clk, st_d1, rng_d1);
	licom::Node d2(tr_d2, clk, st_d2, rng_d2);

	NodeConfig cfg_s1{};
	cfg_s1.node_id = NodeId(0x0001u);
	cfg_s1.solicit_on_startup = false;

	NodeConfig cfg_s2{};
	cfg_s2.node_id = NodeId(0x0002u);
	cfg_s2.solicit_on_startup = false;

	NodeConfig cfg_d1{};
	cfg_d1.node_id = NodeId::solicitation();
	cfg_d1.solicit_on_startup = false;

	NodeConfig cfg_d2{};
	cfg_d2.node_id = NodeId::solicitation();
	cfg_d2.solicit_on_startup = false;

	ASSERT_EQ(s1.init(cfg_s1), Status::Ok);
	ASSERT_EQ(s2.init(cfg_s2), Status::Ok);
	ASSERT_EQ(d1.init(cfg_d1), Status::Ok);
	ASSERT_EQ(d2.init(cfg_d2), Status::Ok);

	step_all({ &s1, &s2, &d1, &d2 }, 20);

	ASSERT_EQ(d1.identity_state(), IdentityState::Active);
	ASSERT_EQ(d2.identity_state(), IdentityState::Active);
	const NodeId id_d1 = d1.state().self_id;
	const NodeId id_d2 = d2.state().self_id;
	EXPECT_TRUE(id_d1.is_dynamic());
	EXPECT_TRUE(id_d2.is_dynamic());
	EXPECT_NE(id_d1, id_d2);

	// Full mesh, no self-entry.
	const std::array<licom::Node*, 4u> nodes{ &s1, &s2, &d1, &d2 };
	const std::array<NodeId, 4u> ids{ NodeId(0x0001u), NodeId(0x0002u), id_d1, id_d2 };
	for (std::size_t i = 0u; i < nodes.size(); ++i) {
		EXPECT_EQ(nodes[i]->state().peers.find(ids[i]), nullptr);
		for (std::size_t j = 0u; j < nodes.size(); ++j) {
			if (i == j) {
				continue;
			}
			EXPECT_NE(nodes[i]->state().peers.find(ids[j]), nullptr);
		}
	}
}

TEST_F(NodeIdentity, LateJoinerDiscoversPeersViaSolicit) {
	rng = SimRandom(502u);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);

	ASSERT_EQ(a.init(make_quiet_cfg(NodeId(1u))), Status::Ok);
	ASSERT_EQ(b.init(make_quiet_cfg(NodeId(2u))), Status::Ok);

	// Late joiner.
	NodeConfig cfg_c{};
	cfg_c.node_id = NodeId(3u);
	cfg_c.solicit_on_startup = true;
	ASSERT_EQ(c.init(cfg_c), Status::Ok);

	step_all({ &a, &b, &c }, 10);

	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
}

TEST_F(NodeIdentity, LateJoinerMutualDiscoveryViaSolicit) {
	rng = SimRandom(502u);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);

	ASSERT_EQ(a.init(make_quiet_cfg(NodeId(1u))), Status::Ok);
	ASSERT_EQ(b.init(make_quiet_cfg(NodeId(2u))), Status::Ok);

	NodeConfig cfg_c{};
	cfg_c.node_id = NodeId(3u);
	cfg_c.solicit_on_startup = true;
	cfg_c.startup_adv_count = 0u; // rely on A/B resp
	ASSERT_EQ(c.init(cfg_c), Status::Ok);

	step_all({ &a, &b, &c }, 10);

	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
}

TEST_F(NodeIdentity, ThreeNodeLossyStartupConverges) {
	rng = SimRandom(503u);
	net.config().drop_rate = 0.3;

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.solicit_on_startup = false;
	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.solicit_on_startup = false;
	NodeConfig cfg_c{};
	cfg_c.node_id = NodeId(3u);
	cfg_c.solicit_on_startup = false;

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);
	ASSERT_EQ(c.init(cfg_c), Status::Ok);

	// Run all 3 startup ADVs + jitter.
	step_all({ &a, &b, &c }, 20);

	EXPECT_NE(a.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
}
