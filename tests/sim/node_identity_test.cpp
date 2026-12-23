#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

#include "licom/node.hpp"
#include "licom/types/base.hpp"
#include "licom/wire/message.hpp"
#include "licom/wire/sections.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::types;
	using namespace licom::wire;
} // namespace

TEST(NodeIdentity, DynamicIdProbesAndAdvertisesOnStartup) {
	SimClock clk;
	SimRandom rng(201u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);

	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId::solicitation(); // dynamic
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);
	EXPECT_TRUE(a.state().self_id.is_broadcast());

	// Startup jitter + 3 probes (up to 500 ms).
	for (int i = 0; i < 12; ++i) {
		clk.advance_ms(50u);
		a.tick();
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(a.poll(), Status::Ok);
	}

	EXPECT_EQ(a.identity_state(), IdentityState::Active);
	EXPECT_TRUE(a.state().self_id.is_dynamic());

	// B discovers A via startup ADV.
	const state::PeerEntry* peer_a = b.state().peers.find(a.state().self_id);
	ASSERT_NE(peer_a, nullptr);
}

TEST(NodeIdentity, ProbingYieldsToLowerHwIdAndBacksOff) {
	SimClock clk;
	SimRandom rng(202u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	HardwareId hw_high{};
	const std::array<std::uint8_t, 4u> b_high{ 0x02u, 0x00u, 0x00u, 0x01u };
	ASSERT_TRUE(hw_high.assign(helpers::Span<const std::uint8_t>(b_high.data(), b_high.size())));

	HardwareId hw_low{};
	const std::array<std::uint8_t, 4u> b_low{ 0x01u, 0x00u, 0x00u, 0x01u };
	ASSERT_TRUE(hw_low.assign(helpers::Span<const std::uint8_t>(b_low.data(), b_low.size())));

	licom::Node a(tr_a, clk, st_a, rng);
	struct FailCap {
		NodeFailure reason = NodeFailure::IdCollision;
		std::size_t count = 0u;
		static void on_fail(NodeFailure r, void* ctx) {
			auto* s = static_cast<FailCap*>(ctx);
			s->reason = r;
			++s->count;
		}
	} fail_cap;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_cap);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId::solicitation();
	cfg_a.hardware_id = hw_high;
	cfg_a.startup_jitter_max_ms = 0u;
	cfg_a.probe_interval_min_ms = 50u;
	cfg_a.probe_interval_max_ms = 50u;
	cfg_a.max_probe_attempts = 2u;
	cfg_a.probe_backoff_ms = 200u;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	// Probe 1.
	a.tick();
	std::array<std::uint8_t, 64u> rx_buf{};
	std::size_t rx_len = 0u;
	state::LinkAddress rx_src{};
	ASSERT_EQ(
		tr_b.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView v1{};
	ASSERT_EQ(MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), v1),
	          Status::Ok);
	SectionIterator it1(v1.sections);
	ParsedSection s1{};
	ASSERT_EQ(it1.next(s1), Status::Ok);
	ASSERT_NE(s1.as_solicitation(), nullptr);
	const NodeId cand1 = s1.as_solicitation()->target_id;

	// Competing probe with lower hw_id forces abandon.
	{
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId::solicitation();
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		SolicitationSection sol{};
		sol.probe = true;
		sol.target_id = cand1;
		sol.payload = hw_low.view();
		ASSERT_EQ(mb.write_section(sol), Status::Ok);
		ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	}
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);

	// Probe 2 claimed via ADV -> exceeds max_probe_attempts.
	a.tick();
	tr_b.clear_rx();
	clk.advance_ms(50u);
	a.tick();
	ASSERT_EQ(
		tr_b.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, rx_src),
		Status::Ok);
	MessageView v2{};
	ASSERT_EQ(MessageView::parse(helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), v2),
	          Status::Ok);
	SectionIterator it2(v2.sections);
	ParsedSection s2{};
	ASSERT_EQ(it2.next(s2), Status::Ok);
	const NodeId cand2 = s2.as_solicitation()->target_id;

	{
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = cand2;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AdvertisementSection adv{};
		adv.ttl = 10u;
		adv.ttl_in_seconds = true;
		adv.payload = hw_low.view();
		ASSERT_EQ(mb.write_section(adv), Status::Ok);
		ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	}
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::ProbeBackoff);
	EXPECT_EQ(fail_cap.count, 1u);
	EXPECT_EQ(fail_cap.reason, NodeFailure::IdAssignmentFailed);
}

TEST(NodeIdentity, StaticCollisionHaltsHigherHwId) {
	SimClock clk;
	SimRandom rng(203u);
	SimNetwork net(&clk, &rng);

	SimStorage st_low;
	SimStorage st_high;
	auto& tr_low = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_high = net.add_node(SimNetwork::make_addr(2u));

	HardwareId hw_low{};
	const std::array<std::uint8_t, 4u> bl{ 0x01u, 0x02u, 0x03u, 0x04u };
	ASSERT_TRUE(hw_low.assign(helpers::Span<const std::uint8_t>(bl.data(), bl.size())));

	HardwareId hw_high{};
	const std::array<std::uint8_t, 4u> bh{ 0x01u, 0x02u, 0x03u, 0x05u };
	ASSERT_TRUE(hw_high.assign(helpers::Span<const std::uint8_t>(bh.data(), bh.size())));

	licom::Node n_low(tr_low, clk, st_low, rng);
	licom::Node n_high(tr_high, clk, st_high, rng);

	struct FailCap {
		NodeFailure reason = NodeFailure::IdAssignmentFailed;
		std::size_t count = 0u;
		static void on_fail(NodeFailure r, void* ctx) {
			auto* s = static_cast<FailCap*>(ctx);
			s->reason = r;
			++s->count;
		}
	} fail_low, fail_high;

	n_low.set_node_failure_handler(&FailCap::on_fail, &fail_low);
	n_high.set_node_failure_handler(&FailCap::on_fail, &fail_high);

	NodeConfig cfg_low{};
	cfg_low.node_id = NodeId(0x0010u);
	cfg_low.hardware_id = hw_low;
	cfg_low.startup_adv_count = 0u;
	cfg_low.solicit_on_startup = false;

	NodeConfig cfg_high{};
	cfg_high.node_id = NodeId(0x0010u);
	cfg_high.hardware_id = hw_high;
	cfg_high.startup_adv_count = 0u;
	cfg_high.solicit_on_startup = false;

	ASSERT_EQ(n_low.init(cfg_low), Status::Ok);
	ASSERT_EQ(n_high.init(cfg_high), Status::Ok);

	ASSERT_EQ(n_low.advertise(10u), Status::Ok);
	ASSERT_EQ(n_high.poll(), Status::Ok);
	EXPECT_EQ(n_high.identity_state(), IdentityState::Halted);
	EXPECT_EQ(fail_high.count, 1u);
	EXPECT_EQ(fail_high.reason, NodeFailure::IdCollision);

	tr_high.clear_rx();
	ASSERT_EQ(n_low.init(cfg_low), Status::Ok);
	{
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId(0x0010u);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AdvertisementSection adv{};
		adv.ttl = 10u;
		adv.ttl_in_seconds = true;
		adv.payload = hw_high.view();
		ASSERT_EQ(mb.write_section(adv), Status::Ok);
		ASSERT_EQ(tr_high.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	}
	ASSERT_EQ(n_low.poll(), Status::Ok);
	EXPECT_EQ(n_low.identity_state(), IdentityState::Active);
	EXPECT_EQ(fail_low.count, 0u);
	EXPECT_GE(tr_high.pending_rx(), 1u);
}

TEST(NodeIdentity, DynamicCollisionYieldsAndReprobes) {
	SimClock clk;
	SimRandom rng(205u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	HardwareId hw_high{};
	const std::array<std::uint8_t, 4u> bh{ 0x02u, 0x00u, 0x00u, 0x02u };
	ASSERT_TRUE(hw_high.assign(helpers::Span<const std::uint8_t>(bh.data(), bh.size())));

	HardwareId hw_low{};
	const std::array<std::uint8_t, 4u> bl{ 0x01u, 0x00u, 0x00u, 0x01u };
	ASSERT_TRUE(hw_low.assign(helpers::Span<const std::uint8_t>(bl.data(), bl.size())));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId::solicitation(); // dynamic
	cfg_a.hardware_id = hw_high;
	cfg_a.solicit_on_startup = false;
	cfg_a.startup_adv_count = 0u;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	// Probe until Active.
	for (int i = 0; i < 12; ++i) {
		clk.advance_ms(50u);
		a.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
	}
	ASSERT_EQ(a.identity_state(), IdentityState::Active);
	const NodeId claimed_id = a.state().self_id;
	ASSERT_TRUE(claimed_id.is_dynamic());

	// Lower hw_id ADV forces yield + re-probe.
	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId::broadcast();
	hdr.sender = claimed_id;
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	AdvertisementSection adv{};
	adv.ttl = 10u;
	adv.ttl_in_seconds = true;
	adv.payload = hw_low.view();
	ASSERT_EQ(mb.write_section(adv), Status::Ok);
	ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Probing);
	EXPECT_TRUE(a.state().self_id.is_broadcast());
}

TEST(NodeIdentity, ConflictingProbeAdvertisesAndBadVersionIgnored) {
	SimClock clk;
	SimRandom rng(206u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(0xB100u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	tr_b.clear_rx();

	HardwareId hw_other{};
	const std::array<std::uint8_t, 4u> bo{ 0xAAu, 0xBBu, 0xCCu, 0xDDu };
	ASSERT_TRUE(hw_other.assign(helpers::Span<const std::uint8_t>(bo.data(), bo.size())));

	// ver=2 ADV ignored.
	{
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId(0x0042u);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		AdvertisementSection adv{};
		adv.ver = 2u; // incompatible with v1
		adv.ttl = 10u;
		adv.ttl_in_seconds = true;
		adv.payload = hw_other.view();
		ASSERT_EQ(mb.write_section(adv), Status::Ok);
		ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	}
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().peers.find(NodeId(0x0042u)), nullptr);

	// Conflicting probe answered with ADV.
	{
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId::broadcast();
		hdr.sender = NodeId::solicitation();
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		SolicitationSection sol{};
		sol.probe = true;
		sol.target_id = NodeId(0xB100u);
		sol.payload = hw_other.view();
		ASSERT_EQ(mb.write_section(sol), Status::Ok);
		ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);
	}
	tr_b.clear_rx();
	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_GE(tr_b.pending_rx(), 1u);

	std::array<std::uint8_t, 64u> rx_buf{};
	std::size_t rx_len = 0u;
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

TEST(NodeIdentity, BroadcastSolicitationTriggersJitteredReply) {
	SimClock clk;
	SimRandom rng(207u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(10u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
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
	std::array<std::uint8_t, 64u> rx_buf{};
	std::size_t rx_len = 0u;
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

TEST(NodeIdentity, UnknownSenderRestartAndLinkAddrUpdate) {
	SimClock clk;
	SimRandom rng(208u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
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

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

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
		pub.payload = helpers::Span<const std::uint8_t>(pl.data(), pl.size());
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
TEST(NodeIdentity, SameHwIdTreatedAsLoopback) {
	SimClock clk;
	SimRandom rng(601u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	// Same HardwareId and static NodeId.
	HardwareId same_hw{};
	const std::array<std::uint8_t, 4u> raw_hw{ 0xDEu, 0xADu, 0xBEu, 0xEFu };
	ASSERT_TRUE(same_hw.assign(helpers::Span<const std::uint8_t>(raw_hw.data(), raw_hw.size())));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);

	struct FailCap {
		std::size_t count = 0u;
		static void on_fail(NodeFailure, void* ctx) {
			++static_cast<FailCap*>(ctx)->count;
		}
	} fail_a, fail_b;

	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);
	b.set_node_failure_handler(&FailCap::on_fail, &fail_b);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(0x0020u);
	cfg_a.hardware_id = same_hw;
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;

	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(0x0020u);
	cfg_b.hardware_id = same_hw;
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	// Matching hw_id ignored as loopback.
	ASSERT_EQ(a.advertise(10u), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(b.identity_state(), IdentityState::Active);
	EXPECT_EQ(fail_b.count, 0u);
}

TEST(NodeIdentity, StaticCollisionEmptyHwIdHalts) {
	SimClock clk;
	SimRandom rng(602u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	HardwareId hw_a{};
	const std::array<std::uint8_t, 4u> raw_a{ 0x01u, 0x02u, 0x03u, 0x04u };
	ASSERT_TRUE(hw_a.assign(helpers::Span<const std::uint8_t>(raw_a.data(), raw_a.size())));

	licom::Node a(tr_a, clk, st_a, rng);
	struct FailCap {
		NodeFailure reason = NodeFailure::IdAssignmentFailed;
		std::size_t count = 0u;
		static void on_fail(NodeFailure r, void* ctx) {
			auto* s = static_cast<FailCap*>(ctx);
			s->reason = r;
			++s->count;
		}
	} fail_a;
	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(0x0030u);
	cfg_a.hardware_id = hw_a;
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	// ADV claiming A's ID with empty hw_id.
	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId::broadcast();
	hdr.sender = NodeId(0x0030u);
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	AdvertisementSection adv{};
	adv.ttl = 10u;
	adv.ttl_in_seconds = true;
	adv.payload = helpers::Span<const std::uint8_t>{}; // empty HardwareId
	ASSERT_EQ(mb.write_section(adv), Status::Ok);
	ASSERT_EQ(tr_b.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);

	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Halted);
	EXPECT_EQ(fail_a.count, 1u);
	EXPECT_EQ(fail_a.reason, NodeFailure::IdCollision);
}

TEST(NodeIdentity, PartitionMergeHaltsCollidingStaticPairs) {
	SimClock clk;
	SimRandom rng(701u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b, st_c, st_d;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));
	auto& tr_d = net.add_node(SimNetwork::make_addr(4u));

	auto make_hw = [](std::uint8_t last_byte) {
		HardwareId hw{};
		const std::array<std::uint8_t, 4u> raw{ 0x01u, 0x00u, 0x00u, last_byte };
		EXPECT_TRUE(hw.assign(helpers::Span<const std::uint8_t>(raw.data(), raw.size())));
		return hw;
	};

	const HardwareId hw_a = make_hw(0x01u);
	const HardwareId hw_b = make_hw(0x02u);
	const HardwareId hw_c = make_hw(0x03u);
	const HardwareId hw_d = make_hw(0x04u);

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);
	licom::Node d(tr_d, clk, st_d, rng);

	struct FailCap {
		std::size_t count = 0u;
		NodeFailure last = NodeFailure::IdAssignmentFailed;
		static void on_fail(NodeFailure r, void* ctx) {
			auto* s = static_cast<FailCap*>(ctx);
			s->last = r;
			++s->count;
		}
	} fail_a, fail_b, fail_c, fail_d;

	a.set_node_failure_handler(&FailCap::on_fail, &fail_a);
	b.set_node_failure_handler(&FailCap::on_fail, &fail_b);
	c.set_node_failure_handler(&FailCap::on_fail, &fail_c);
	d.set_node_failure_handler(&FailCap::on_fail, &fail_d);

	auto make_cfg = [](NodeId id, const HardwareId& hw) {
		NodeConfig cfg{};
		cfg.node_id = id;
		cfg.hardware_id = hw;
		cfg.startup_adv_count = 0u;
		cfg.solicit_on_startup = false;
		return cfg;
	};

	ASSERT_EQ(a.init(make_cfg(NodeId(0x0010u), hw_a)), Status::Ok);
	ASSERT_EQ(b.init(make_cfg(NodeId(0x0020u), hw_b)), Status::Ok);
	ASSERT_EQ(c.init(make_cfg(NodeId(0x0010u), hw_c)), Status::Ok);
	ASSERT_EQ(d.init(make_cfg(NodeId(0x0020u), hw_d)), Status::Ok);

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
	EXPECT_EQ(fail_c.last, NodeFailure::IdCollision);
	EXPECT_EQ(fail_d.count, 1u);
	EXPECT_EQ(fail_d.last, NodeFailure::IdCollision);
}

TEST(NodeIdentity, PartitionMergeReprobesCollidingDynamicPairs) {
	SimClock clk;
	SimRandom net_rng(702u);
	SimNetwork net(&clk, &net_rng);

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

	auto make_hw = [](std::uint8_t last_byte) {
		HardwareId hw{};
		const std::array<std::uint8_t, 4u> raw{ 0x01u, 0x00u, 0x00u, last_byte };
		EXPECT_TRUE(hw.assign(helpers::Span<const std::uint8_t>(raw.data(), raw.size())));
		return hw;
	};

	const HardwareId hw_a = make_hw(0x01u); // < C
	const HardwareId hw_b = make_hw(0x02u); // < D
	const HardwareId hw_c = make_hw(0x03u);
	const HardwareId hw_d = make_hw(0x04u);

	licom::Node a(tr_a, clk, st_a, rng_a);
	licom::Node b(tr_b, clk, st_b, rng_b);
	licom::Node c(tr_c, clk, st_c, rng_c);
	licom::Node d(tr_d, clk, st_d, rng_d);

	auto make_cfg = [](const HardwareId& hw) {
		NodeConfig cfg{};
		cfg.node_id = NodeId::solicitation(); // dynamic
		cfg.hardware_id = hw;
		cfg.startup_jitter_max_ms = 0u;
		cfg.probe_interval_min_ms = 50u;
		cfg.probe_interval_max_ms = 50u;
		cfg.startup_adv_count = 0u;
		cfg.solicit_on_startup = false;
		return cfg;
	};

	ASSERT_EQ(a.init(make_cfg(hw_a)), Status::Ok);
	ASSERT_EQ(b.init(make_cfg(hw_b)), Status::Ok);
	ASSERT_EQ(c.init(make_cfg(hw_c)), Status::Ok);
	ASSERT_EQ(d.init(make_cfg(hw_d)), Status::Ok);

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
	for (int i = 0; i < 20; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		d.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
		ASSERT_EQ(d.poll(), Status::Ok);
	}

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

TEST(NodeIdentity, ThreeNodeDynamicContentionResolvesUnique) {
	SimClock clk;
	SimRandom net_rng(401u);
	SimNetwork net(&clk, &net_rng);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	// Same RNG seeds force initial collision.
	SimRandom rng_a(777u);
	SimRandom rng_b(777u);
	SimRandom rng_c(777u);

	HardwareId hw_a{}, hw_b{}, hw_c{};
	const std::array<std::uint8_t, 4u> ba{ 0x01u, 0x00u, 0x00u, 0x01u }; // lowest
	const std::array<std::uint8_t, 4u> bb{ 0x01u, 0x00u, 0x00u, 0x02u }; // middle
	const std::array<std::uint8_t, 4u> bc{ 0x01u, 0x00u, 0x00u, 0x03u }; // highest
	ASSERT_TRUE(hw_a.assign(helpers::Span<const std::uint8_t>(ba.data(), ba.size())));
	ASSERT_TRUE(hw_b.assign(helpers::Span<const std::uint8_t>(bb.data(), bb.size())));
	ASSERT_TRUE(hw_c.assign(helpers::Span<const std::uint8_t>(bc.data(), bc.size())));

	licom::Node a(tr_a, clk, st_a, rng_a);
	licom::Node b(tr_b, clk, st_b, rng_b);
	licom::Node c(tr_c, clk, st_c, rng_c);

	auto make_cfg = [](const HardwareId& hw) {
		NodeConfig cfg{};
		cfg.node_id = NodeId::solicitation(); // dynamic
		cfg.hardware_id = hw;
		cfg.startup_jitter_max_ms = 0u;
		cfg.probe_interval_min_ms = 50u;
		cfg.probe_interval_max_ms = 50u;
		cfg.solicit_on_startup = false;
		return cfg;
	};

	ASSERT_EQ(a.init(make_cfg(hw_a)), Status::Ok);
	ASSERT_EQ(b.init(make_cfg(hw_b)), Status::Ok);
	ASSERT_EQ(c.init(make_cfg(hw_c)), Status::Ok);

	// Probe, resolve, advertise.
	for (int i = 0; i < 40; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
	}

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

TEST(NodeIdentity, FourNodeMixedStaticDynamicDiscovery) {
	SimClock clk;
	SimRandom net_rng(501u);
	SimNetwork net(&clk, &net_rng);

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

	for (int i = 0; i < 20; ++i) {
		clk.advance_ms(50u);
		s1.tick();
		s2.tick();
		d1.tick();
		d2.tick();
		ASSERT_EQ(s1.poll(), Status::Ok);
		ASSERT_EQ(s2.poll(), Status::Ok);
		ASSERT_EQ(d1.poll(), Status::Ok);
		ASSERT_EQ(d2.poll(), Status::Ok);
	}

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

TEST(NodeIdentity, LateJoinerDiscoversPeersViaSolicit) {
	SimClock clk;
	SimRandom rng(502u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u; // rely on C's startup SOLICITATION
	cfg_a.solicit_on_startup = false;

	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	// Late joiner.
	NodeConfig cfg_c{};
	cfg_c.node_id = NodeId(3u);
	cfg_c.solicit_on_startup = true;
	ASSERT_EQ(c.init(cfg_c), Status::Ok);

	for (int i = 0; i < 10; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
	}

	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
}

TEST(NodeIdentity, LateJoinerMutualDiscoveryViaSolicit) {
	SimClock clk;
	SimRandom rng(502u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a, st_b, st_c;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	licom::Node c(tr_c, clk, st_c, rng);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.startup_adv_count = 0u; // rely on C's startup SOLICITATION
	cfg_a.solicit_on_startup = false;

	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	NodeConfig cfg_c{};
	cfg_c.node_id = NodeId(3u);
	cfg_c.solicit_on_startup = true;
	cfg_c.startup_adv_count = 0u; // rely on A/B resp
	ASSERT_EQ(c.init(cfg_c), Status::Ok);

	for (int i = 0; i < 10; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
	}

	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
}

TEST(NodeIdentity, ThreeNodeLossyStartupConverges) {
	SimClock clk;
	SimRandom rng(503u);
	SimNetwork net(&clk, &rng);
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
	for (int i = 0; i < 20; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
	}

	EXPECT_NE(a.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(b.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	EXPECT_NE(c.state().peers.find(NodeId(2u)), nullptr);
}
