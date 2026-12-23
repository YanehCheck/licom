#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/types/base.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/security.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_crypto.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {

	using namespace licom;
	using namespace licom::sim;
	using namespace licom::types;

} // namespace

TEST(SimHarnessTest, ClockWrapAndSubMsAdvance) {
	SimClock clk(0xFFFFFFF0u);
	EXPECT_EQ(clk.now_ms(), 0xFFFFFFF0u);
	clk.advance_ms(32u);
	EXPECT_EQ(clk.now_ms(), 16u);

	clk.set_us(0xFFFFFFF0u);
	EXPECT_EQ(clk.now_us(), 0xFFFFFFF0u);
	clk.advance_us(32u);
	EXPECT_EQ(clk.now_us(), 16u);

	clk.set_ms(100u);
	clk.advance_us(1500u);
	EXPECT_EQ(clk.now_ms(), 101u);
	clk.advance_us(500u);
	EXPECT_EQ(clk.now_ms(), 102u);
}

TEST(SimHarnessTest, RandomDeterministicAndStorageRoundtrip) {
	SimRandom r1(42u);
	SimRandom r2(42u);
	std::array<std::uint8_t, 16u> b1{};
	std::array<std::uint8_t, 16u> b2{};
	ASSERT_EQ(r1.fill(helpers::Span<std::uint8_t>(b1.data(), b1.size())), Status::Ok);
	ASSERT_EQ(r2.fill(helpers::Span<std::uint8_t>(b2.data(), b2.size())), Status::Ok);
	EXPECT_EQ(b1, b2);

	SimStorage st;
	RestartEpoch ep{};
	EXPECT_EQ(st.load_epoch(ep), Status::NotFound);
	ASSERT_EQ(st.save_epoch(RestartEpoch(77u)), Status::Ok);
	ASSERT_EQ(st.load_epoch(ep), Status::Ok);
	EXPECT_EQ(ep, RestartEpoch(77u));
}

TEST(SimHarnessTest, CryptoSealOpenAndTamperRejection) {
	SimCryptoBackend crypto;
	const SecuritySuite suite = SecuritySuite::chacha20_poly1305_aead();
	ASSERT_TRUE(crypto.supports(suite));

	std::array<std::uint8_t, 12u> nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
	std::array<std::uint8_t, 14u> aad{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
	std::array<std::uint8_t, 6u> payload{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
	const auto orig = payload;
	std::array<std::uint8_t, 16u> tag{};

	ASSERT_EQ(crypto.seal(suite, 1u,
	                      helpers::Span<const std::uint8_t>(nonce.data(), nonce.size()),
	                      helpers::Span<const std::uint8_t>(aad.data(), aad.size()),
	                      helpers::Span<std::uint8_t>(payload.data(), payload.size()),
	                      helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);
	EXPECT_NE(payload, orig);

	// Tampered tag -> Status::Security.
	tag[0] ^= 0x01u;
	EXPECT_EQ(crypto.open(suite, 1u,
	                      helpers::Span<const std::uint8_t>(nonce.data(), nonce.size()),
	                      helpers::Span<const std::uint8_t>(aad.data(), aad.size()),
	                      helpers::Span<std::uint8_t>(payload.data(), payload.size()),
	                      helpers::Span<const std::uint8_t>(tag.data(), tag.size())),
	          Status::Security);
	EXPECT_NE(payload, orig);

	// Restored tag -> Ok.
	tag[0] ^= 0x01u;
	ASSERT_EQ(crypto.open(suite, 1u,
	                      helpers::Span<const std::uint8_t>(nonce.data(), nonce.size()),
	                      helpers::Span<const std::uint8_t>(aad.data(), aad.size()),
	                      helpers::Span<std::uint8_t>(payload.data(), payload.size()),
	                      helpers::Span<const std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);
	EXPECT_EQ(payload, orig);
}

TEST(SimNetworkTest, UnicastDelayLossDupAndReorder) {
	SimClock clk(0xFFFFFFF8u);
	SimRandom rng(123u);
	SimNetworkConfig cfg{};
	cfg.min_delay_ms = 20u;
	cfg.max_delay_ms = 20u;
	SimNetwork net(&clk, &rng, cfg);

	auto& tx = net.add_node(SimNetwork::make_addr(1u));
	auto& rx = net.add_node(SimNetwork::make_addr(2u));
	ASSERT_EQ(tx.init(), Status::Ok);
	ASSERT_EQ(rx.init(), Status::Ok);

	const std::array<std::uint8_t, 3u> d1{1u, 2u, 3u};
	const std::array<std::uint8_t, 3u> d2{4u, 5u, 6u};

	// First packet dropped.
	net.drop_next(1u);
	ASSERT_EQ(tx.send_unicast(rx.address(), helpers::Span<const std::uint8_t>(d1.data(), d1.size()),
	                          Priority::default_value()),
	          Status::Ok);
	EXPECT_EQ(net.dropped_count(), 1u);

	// 20ms delay across 32-bit wrap.
	ASSERT_EQ(tx.send_unicast(rx.address(), helpers::Span<const std::uint8_t>(d1.data(), d1.size()),
	                          Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(tx.send_unicast(rx.address(), helpers::Span<const std::uint8_t>(d2.data(), d2.size()),
	                          Priority::default_value()),
	          Status::Ok);

	std::array<std::uint8_t, 16u> buf{};
	std::size_t len = 0u;
	state::LinkAddress src{};
	EXPECT_EQ(rx.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src),
	          Status::WouldBlock);

	clk.advance_ms(20u); // wraps past 0
	net.config().reverse_reorder = true;
	ASSERT_EQ(rx.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src),
	          Status::Ok);
	EXPECT_EQ(len, 3u);
	EXPECT_EQ(buf[0], 4u);
	EXPECT_EQ(src, tx.address());

	ASSERT_EQ(rx.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src),
	          Status::Ok);
	EXPECT_EQ(buf[0], 1u);
	EXPECT_EQ(rx.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src),
	          Status::WouldBlock);
}

