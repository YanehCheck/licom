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

TEST(NodeLifecycle, InitLoadsAndIncrementsEpochWithWrap) {
	SimClock clk;
	SimRandom rng(99u);
	SimStorage storage;
	SimNetwork net(&clk, &rng);
	auto& tr = net.add_node(SimNetwork::make_addr(1u));

	// First boot stores random epoch.
	{
		licom::Node node(tr, clk, storage, rng);
		ASSERT_EQ(node.init(NodeId(0x0001u)), Status::Ok);
		EXPECT_TRUE(tr.is_initialized());
		EXPECT_TRUE(storage.has_epoch());
		EXPECT_EQ(node.state().self_id, NodeId(0x0001u));
		EXPECT_EQ(node.state().self_epoch, storage.epoch());
	}

	// Wrap 255 -> 0.
	storage.set_epoch(RestartEpoch(255u));
	{
		licom::Node node(tr, clk, storage, rng);
		ASSERT_EQ(node.init(NodeId(0x0001u)), Status::Ok);
		EXPECT_EQ(node.state().self_epoch, RestartEpoch(0u));
		EXPECT_EQ(storage.epoch(), RestartEpoch(0u));
	}
}

TEST(NodeLifecycle, AdvertiseExpiryAndDepartureWithWrap) {
	SimClock clk(0xFFFFFF00u);
	SimRandom rng(7u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);
	ASSERT_EQ(a.init(NodeId(1u)), Status::Ok);
	ASSERT_EQ(b.init(NodeId(2u)), Status::Ok);

	// 1s TTL ADV.
	ASSERT_EQ(a.advertise(1u), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_NE(b.state().peers.find(NodeId(1u)), nullptr);
	// Loopback ignored.
	ASSERT_EQ(a.poll(), Status::Ok);
	EXPECT_EQ(a.state().peers.find(NodeId(1u)), nullptr);

	// Past 1s across 32-bit wrap.
	clk.advance_ms(1001u);
	b.tick();
	EXPECT_EQ(b.state().peers.find(NodeId(1u)), nullptr);

	// Permanent TTL (0xFFFF) cleared by 0.
	ASSERT_EQ(a.advertise(0xFFFFu), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	ASSERT_NE(b.state().peers.find(NodeId(1u)), nullptr);

	clk.advance_ms(60000u);
	b.tick();
	EXPECT_NE(b.state().peers.find(NodeId(1u)), nullptr);

	ASSERT_EQ(a.advertise(0u), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(b.state().peers.find(NodeId(1u)), nullptr);
}

TEST(NodeLifecycle, SolicitLeaveRejoinAndMaxRx) {
	SimClock clk;
	SimRandom rng(204u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	licom::Node b(tr_b, clk, st_b, rng);

	std::vector<std::pair<NodeId, PeerEvent>> events_b;
	b.set_peer_event_handler(
		[](NodeId id, PeerEvent ev, void* ctx) {
			static_cast<std::vector<std::pair<NodeId, PeerEvent>>*>(ctx)->emplace_back(id, ev);
		},
		&events_b);

	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.capabilities.max_rx = 128u;
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;

	NodeConfig cfg_b{};
	cfg_b.node_id = NodeId(2u);
	cfg_b.startup_adv_count = 0u;
	cfg_b.solicit_on_startup = false;

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	// Targeted solicit -> unicast ADV with max_rx=128.
	ASSERT_EQ(b.solicit(NodeId(1u)), Status::Ok);
	ASSERT_EQ(a.poll(), Status::Ok);
	ASSERT_EQ(b.poll(), Status::Ok);

	const state::PeerEntry* peer_a = b.state().peers.find(NodeId(1u));
	ASSERT_NE(peer_a, nullptr);
	EXPECT_EQ(b.effective_max_rx(NodeId(1u)), 128u);
	ASSERT_EQ(events_b.size(), 1u);
	EXPECT_EQ(events_b[0].second, PeerEvent::Appeared);

	// Over max_rx fails.
	std::array<std::uint8_t, 200u> big_frame{};
	EXPECT_EQ(b.send_reliable_unicast(
				  NodeId(1u), peer_a->addr, SequenceNumber(1u),
				  helpers::Span<const std::uint8_t>(big_frame.data(), big_frame.size()),
				  Priority::default_value()),
	          Status::TooLarge);

	// Leave sends ttl=0; rejoin bumps epoch.
	const RestartEpoch epoch_before = a.state().self_epoch;
	ASSERT_EQ(a.leave(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Halted);
	ASSERT_EQ(b.poll(), Status::Ok);
	EXPECT_EQ(b.state().peers.find(NodeId(1u)), nullptr);
	ASSERT_EQ(events_b.size(), 2u);
	EXPECT_EQ(events_b[1].second, PeerEvent::Left);

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	EXPECT_EQ(a.state().self_epoch,
	          RestartEpoch(static_cast<std::uint8_t>(epoch_before.raw() + 1u)));
}

TEST(NodeLifecycle, PeriodicAdvertiseRefreshBeforeTtl) {
	SimClock clk;
	SimRandom rng(209u);
	SimNetwork net(&clk, &rng);

	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a{};
	cfg_a.node_id = NodeId(1u);
	cfg_a.advertisement_ttl_s = 9u; // TTL/3 = 3s
	cfg_a.startup_adv_count = 0u;
	cfg_a.solicit_on_startup = false;
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	tr_b.clear_rx();
	// Past TTL/3 (3s) + jitter.
	clk.advance_ms(3500u);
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
	SectionIterator it(view.sections);
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	EXPECT_NE(sec.as_advertisement(), nullptr);
}

TEST(NodeLifecycle, ThreeNodeStartupAdvertisesPopulatePeers) {
	SimClock clk;
	SimRandom rng(301u);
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

	// Run startup ADVs.
	for (int i = 0; i < 10; ++i) {
		clk.advance_ms(50u);
		a.tick();
		b.tick();
		c.tick();
		ASSERT_EQ(a.poll(), Status::Ok);
		ASSERT_EQ(b.poll(), Status::Ok);
		ASSERT_EQ(c.poll(), Status::Ok);
	}

	// Each knows the other two, not itself.
	EXPECT_EQ(a.state().peers.find(NodeId(1u)), nullptr);
	ASSERT_NE(a.state().peers.find(NodeId(2u)), nullptr);
	ASSERT_NE(a.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_EQ(a.state().peers.find(NodeId(2u))->addr, tr_b.address());
	EXPECT_EQ(a.state().peers.find(NodeId(3u))->addr, tr_c.address());

	EXPECT_EQ(b.state().peers.find(NodeId(2u)), nullptr);
	ASSERT_NE(b.state().peers.find(NodeId(1u)), nullptr);
	ASSERT_NE(b.state().peers.find(NodeId(3u)), nullptr);
	EXPECT_EQ(b.state().peers.find(NodeId(1u))->addr, tr_a.address());
	EXPECT_EQ(b.state().peers.find(NodeId(3u))->addr, tr_c.address());

	EXPECT_EQ(c.state().peers.find(NodeId(3u)), nullptr);
	ASSERT_NE(c.state().peers.find(NodeId(1u)), nullptr);
	ASSERT_NE(c.state().peers.find(NodeId(2u)), nullptr);
	EXPECT_EQ(c.state().peers.find(NodeId(1u))->addr, tr_a.address());
	EXPECT_EQ(c.state().peers.find(NodeId(2u))->addr, tr_b.address());
}

TEST(NodeLifecycle, EvictsObserverPeersFirstWhenFull) {
	state::PeerTable table;
	const state::LinkAddress addr = SimNetwork::make_addr(1u);

	// Fill table with one OBSERVER in the middle.
	const NodeId obs_id(0x0002u);
	for (std::size_t i = 0u; i < LICOM_MAX_PEERS; ++i) {
		const NodeId id(static_cast<std::uint16_t>(i + 1u));
		Capabilities caps{};
		if (id == obs_id) {
			caps.ntype = NodeType::Observer;
		}
		ASSERT_NE(table.upsert(id, addr, RestartEpoch(1u), caps, 5000u, 0u, false), nullptr);
	}
	ASSERT_NE(table.find(obs_id), nullptr);

	// Evicts OBSERVER first.
	const NodeId new_id(static_cast<std::uint16_t>(LICOM_MAX_PEERS + 1u));
	ASSERT_NE(table.upsert(new_id, addr, RestartEpoch(1u), Capabilities{}, 5000u, 0u, false),
	          nullptr);
	EXPECT_EQ(table.find(obs_id), nullptr);
	EXPECT_NE(table.find(new_id), nullptr);
}
