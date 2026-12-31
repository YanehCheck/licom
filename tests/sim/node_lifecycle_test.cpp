#include <gtest/gtest.h>

#include <array>
#include <cstdint>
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

	class NodeLifecycle : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 99u };
		SimNetwork net{ &clk, &rng };

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		std::vector<ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}
	};

} // namespace

TEST_F(NodeLifecycle, InitLoadsAndIncrementsEpochWithWrap) {
	REQUIRE_CONFIG(!LICOM_USE_VOLATILE_STORAGE);
	SimStorage storage;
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

TEST_F(NodeLifecycle, AdvertiseExpiryAndDepartureWithWrap) {
	clk.set_ms(0xFFFFFF00u);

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

TEST_F(NodeLifecycle, SolicitLeaveRejoinAndMaxRx) {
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

	NodeConfig cfg_a = make_quiet_cfg(NodeId(1u));
	cfg_a.capabilities.max_rx = 128u;
	NodeConfig cfg_b = make_quiet_cfg(NodeId(2u));

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
	ASSERT_EQ(b.init(cfg_b), Status::Ok);

	// Targeted solicit -> unicast ADV with max_rx=128.
	ASSERT_EQ(b.solicit(NodeId(1u)), Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(a.poll(), Status::Ok);
	}
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(b.poll(), Status::Ok);
	}

	const state::PeerEntry* peer_a = b.state().peers.find(NodeId(1u));
	ASSERT_NE(peer_a, nullptr);
	EXPECT_EQ(b.effective_max_rx(NodeId(1u)), 128u);
	ASSERT_EQ(events_b.size(), 1u);
	EXPECT_EQ(events_b[0].second, PeerEvent::Appeared);

	// Over max_rx fails.
	std::array<std::uint8_t, 200u> big_frame{};
	EXPECT_EQ(b.send_reliable_unicast(NodeId(1u), peer_a->addr, SequenceNumber(1u),
	                                  as_bytes(big_frame), Priority::default_value()),
	          Status::TooLarge);

	// Leave sends ttl=0; rejoin bumps epoch.
	const RestartEpoch epoch_before = a.state().self_epoch;
	ASSERT_EQ(a.leave(), Status::Ok);
	EXPECT_EQ(a.identity_state(), IdentityState::Halted);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(b.poll(), Status::Ok);
	}
	EXPECT_EQ(b.state().peers.find(NodeId(1u)), nullptr);
	ASSERT_EQ(events_b.size(), 2u);
	EXPECT_EQ(events_b[1].second, PeerEvent::Left);

	ASSERT_EQ(a.init(cfg_a), Status::Ok);
#if !LICOM_USE_VOLATILE_STORAGE
	EXPECT_EQ(a.state().self_epoch,
	          RestartEpoch(static_cast<std::uint8_t>(epoch_before.raw() + 1u)));
#endif // !LICOM_USE_VOLATILE_STORAGE
}

TEST_F(NodeLifecycle, PeriodicAdvertiseRefreshBeforeTtl) {
	SimStorage st_a;
	SimStorage st_b;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node a(tr_a, clk, st_a, rng);
	NodeConfig cfg_a = make_quiet_cfg(NodeId(1u));
	cfg_a.advertisement_ttl_s = 9u; // TTL/3 = 3s
	ASSERT_EQ(a.init(cfg_a), Status::Ok);

	tr_b.clear_rx();
	// Past TTL/3 (3s) + jitter.
	clk.advance_ms(3500u);
	a.tick();

	ASSERT_GE(tr_b.pending_rx(), 1u);
	const auto sections = next_frame(tr_b);
	ASSERT_FALSE(sections.empty());
	EXPECT_NE(sections[0].as_advertisement(), nullptr);
}

TEST_F(NodeLifecycle, ThreeNodeStartupAdvertisesPopulatePeers) {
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

TEST_F(NodeLifecycle, RejectsPeersWhenFull) {
	state::PeerTable table;
	const state::LinkAddress addr = SimNetwork::make_addr(1u);

	for (std::size_t i = 0u; i < LICOM_MAX_PEERS; ++i) {
		const NodeId id(static_cast<std::uint16_t>(i + 1u));
		ASSERT_NE(table.upsert(id, addr, RestartEpoch(1u), Capabilities{}, 5000u, 0u, false),
		          nullptr);
	}
	ASSERT_EQ(table.size(), LICOM_MAX_PEERS);

	// Table is full; new peer must be rejected.
	const NodeId new_id(static_cast<std::uint16_t>(LICOM_MAX_PEERS + 1u));
	EXPECT_EQ(table.upsert(new_id, addr, RestartEpoch(1u), Capabilities{}, 5000u, 0u, false),
	          nullptr);
	EXPECT_EQ(table.find(new_id), nullptr);
}
