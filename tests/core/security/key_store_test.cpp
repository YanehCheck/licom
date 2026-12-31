#include <array>
#include <cstddef>
#include <cstdint>

#include <gtest/gtest.h>

#include "licom/config.hpp"
#if LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
#include "licom/interfaces/key_store.hpp"
#include "licom/security/key_store.hpp"

namespace {
	using namespace licom;
	using licom::Status;
	using licom::helpers::Span;
	using licom::interfaces::IKeyStore;
	using licom::interfaces::KeyMetadata;
	using licom::interfaces::KeyPeerContext;
	using licom::types::HardwareId;
	using licom::types::NodeId;
	using licom::types::SecuritySuite;

	template <std::size_t N> Span<const std::uint8_t> cspan(const std::array<std::uint8_t, N>& a) {
		return Span<const std::uint8_t>(a.data(), a.size());
	}

	template <std::size_t N> Span<std::uint8_t> mspan(std::array<std::uint8_t, N>& a) {
		return Span<std::uint8_t>(a.data(), a.size());
	}

	HardwareId make_hw(std::uint8_t b0, std::uint8_t b1, std::uint8_t b2, std::uint8_t b3) {
		const std::array<std::uint8_t, 4u> raw{ b0, b1, b2, b3 };
		HardwareId hw{};
		(void) hw.assign(cspan(raw));
		return hw;
	}
} // namespace

TEST(StaticKeyStore, MetadataDefaultPermitsAnyKnownSuiteAndAnyPeer) {
	const KeyMetadata meta{};
	EXPECT_TRUE(meta.allows(NodeId(0x0001u), SecuritySuite::aes128_gcm_aead(), true));
	EXPECT_TRUE(
		meta.allows(NodeId::solicitation(), SecuritySuite::chacha20_poly1305_aead(), false));
	EXPECT_FALSE(meta.allows(NodeId(0x0001u), SecuritySuite::null(), true));
}

TEST(StaticKeyStore, MetadataEnforcesDirectionSuiteAndPeerScope) {
	const HardwareId hw_a = make_hw(0xDEu, 0xADu, 0xBEu, 0xEFu);
	const HardwareId hw_b = make_hw(0xCAu, 0xFEu, 0xBAu, 0xBEu);

	KeyMetadata meta{};
	meta.allowed_suites = static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());
	meta.peer_id = NodeId(0x0042u);
	meta.hw_id = hw_a;
	meta.tag = 0x10u;
	meta.allow_tx = true;
	meta.allow_rx = false;

	const KeyPeerContext match{ NodeId(0x0042u), hw_a, 0x10u };
	EXPECT_TRUE(meta.allows(match, SecuritySuite::aes128_gcm_aead(), true));
	EXPECT_FALSE(meta.allows(match, SecuritySuite::aes128_gcm_aead(), false));
	EXPECT_FALSE(meta.allows(match, SecuritySuite::chacha20_poly1305_aead(), true));

	// Mismatched peer_id, hw_id, or tag must be rejected.
	EXPECT_FALSE(meta.allows(KeyPeerContext{ NodeId(0x0043u), hw_a, 0x10u },
	                         SecuritySuite::aes128_gcm_aead(), true));
	EXPECT_FALSE(meta.allows(KeyPeerContext{ NodeId(0x0042u), hw_b, 0x10u },
	                         SecuritySuite::aes128_gcm_aead(), true));
	EXPECT_FALSE(meta.allows(KeyPeerContext{ NodeId(0x0042u), hw_a, 0x11u },
	                         SecuritySuite::aes128_gcm_aead(), true));
	EXPECT_FALSE(meta.allows(NodeId::solicitation(), SecuritySuite::aes128_gcm_aead(), true));
}

TEST(StaticKeyStore, AddFindRemoveAndClear) {
	if (licom::security::StaticKeyStore::kDynamicCapacity < 1u) {
		GTEST_SKIP() << "needs: kDynamicCapacity >= 1";
	}
	licom::security::StaticKeyStore store;
	const std::array<std::uint8_t, 16u> k1{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
	};

	EXPECT_EQ(store.count(), 0u);
	EXPECT_EQ(store.add_key(1u, cspan(k1)), Status::Ok);
	EXPECT_EQ(store.count(), 1u);
	EXPECT_EQ(store.add_key(1u, cspan(k1)), Status::AlreadyExists);

	std::array<std::uint8_t, config::kMaxSecurityKeyLength> out{};
	std::size_t out_len = 0u;
	KeyMetadata out_meta{};
	EXPECT_EQ(store.find_key(1u, mspan(out), out_len, &out_meta), Status::Ok);
	EXPECT_EQ(out_len, 16u);
	for (std::size_t i = 0u; i < 16u; ++i) {
		EXPECT_EQ(out[i], k1[i]);
	}

	std::array<std::uint8_t, 8u> too_small{};
	EXPECT_EQ(store.find_key(1u, mspan(too_small), out_len), Status::BufferFull);
	EXPECT_EQ(store.find_key(99u, mspan(out), out_len), Status::NotFound);

	EXPECT_EQ(store.remove_key(1u), Status::Ok);
	EXPECT_EQ(store.remove_key(1u), Status::NotFound);
	EXPECT_EQ(store.count(), 0u);
	EXPECT_EQ(store.find_key(1u, mspan(out), out_len), Status::NotFound);

	EXPECT_EQ(store.add_key(2u, cspan(k1)), Status::Ok);
	store.clear();
	EXPECT_EQ(store.count(), 0u);
}

TEST(StaticKeyStore, RejectsInvalidLengthsAndFullCapacity) {
	licom::security::StaticKeyStore store;
	EXPECT_EQ(store.add_key(0u, Span<const std::uint8_t>{}), Status::BadValue);

	const std::array<std::uint8_t, 33u> too_long{};
	EXPECT_EQ(store.add_key(0u, cspan(too_long)), Status::BadValue);

	const std::array<std::uint8_t, 16u> valid{ 1u };
	for (std::size_t i = 0u; i < licom::security::StaticKeyStore::kDynamicCapacity; ++i) {
		EXPECT_EQ(store.add_key(static_cast<std::uint8_t>(i), cspan(valid)), Status::Ok);
	}
	EXPECT_EQ(store.add_key(250u, cspan(valid)), Status::NoResources);
}

TEST(StaticKeyStore, SelectTxKeyPrefersPeerScopedOverShared) {
	static constexpr std::array<std::uint8_t, 16u> shared_key{ 0xAAu };
	static constexpr std::array<std::uint8_t, 16u> peer_key{ 0xBBu };
	static constexpr std::uint16_t kSuiteMask =
		static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());

	static constexpr KeyMetadata shared_meta{ kSuiteMask };
	static constexpr KeyMetadata peer_meta = []() constexpr {
		KeyMetadata m{};
		m.allowed_suites = kSuiteMask;
		m.peer_id = NodeId(0x0020u);
		return m;
	}();

	licom::security::StaticKeyStore store;
	LICOM_DEFINE_KEYS(store, LICOM_DEFINE_KEY(10u, shared_key, shared_meta),
	                  LICOM_DEFINE_KEY(20u, peer_key, peer_meta));

	std::uint8_t selected = 0u;
	EXPECT_EQ(store.select_tx_key(NodeId(0x0020u), SecuritySuite::aes128_gcm_aead(), selected),
	          Status::Ok);
	EXPECT_EQ(selected, 20u);

	EXPECT_EQ(store.select_tx_key(NodeId(0x0030u), SecuritySuite::aes128_gcm_aead(), selected),
	          Status::Ok);
	EXPECT_EQ(selected, 10u);

	EXPECT_EQ(
		store.select_tx_key(NodeId(0x0020u), SecuritySuite::chacha20_poly1305_aead(), selected),
		Status::NotFound);
}

TEST(StaticKeyStore, SelectTxKeyPrecedenceHwOverIdOverTagOverShared) {
	if (licom::security::StaticKeyStore::kDynamicCapacity < 1u) {
		GTEST_SKIP() << "needs: kDynamicCapacity >= 1";
	}

	static constexpr std::array<std::uint8_t, 16u> k_shared{ 0x01u };
	static constexpr std::array<std::uint8_t, 16u> k_tag{ 0x02u };
	static constexpr std::array<std::uint8_t, 16u> k_peer{ 0x03u };
	const std::array<std::uint8_t, 16u> k_hw{ 0x04u };

	const HardwareId target_hw = make_hw(0x11u, 0x22u, 0x33u, 0x44u);
	const HardwareId other_hw = make_hw(0x55u, 0x66u, 0x77u, 0x88u);
	static constexpr NodeId target_id(0x0020u);
	static constexpr NodeId other_id(0x0030u);
	static constexpr std::uint8_t target_tag = 0x07u;
	static constexpr std::uint8_t other_tag = 0x08u;
	static constexpr auto suite = SecuritySuite::aes128_gcm_aead();
	static constexpr std::uint16_t kSuiteMask = static_cast<std::uint16_t>(1u << suite.raw());

	static constexpr KeyMetadata base{ kSuiteMask };
	static constexpr KeyMetadata tag_meta = []() constexpr {
		KeyMetadata m{};
		m.allowed_suites = kSuiteMask;
		m.tag = target_tag;
		return m;
	}();
	static constexpr KeyMetadata peer_meta = []() constexpr {
		KeyMetadata m{};
		m.allowed_suites = kSuiteMask;
		m.peer_id = target_id;
		return m;
	}();

	licom::security::StaticKeyStore store;
	// Insert in reverse specificity order (shared -> tag -> peer -> hw)
	// to prove specificity wins regardless of insertion order.
	LICOM_DEFINE_KEYS(store, LICOM_DEFINE_KEY(1u, k_shared, base),
	                  LICOM_DEFINE_KEY(2u, k_tag, tag_meta),
	                  LICOM_DEFINE_KEY(3u, k_peer, peer_meta));

	KeyMetadata hw_meta = base;
	hw_meta.hw_id = target_hw;
	ASSERT_EQ(store.add_key(4u, cspan(k_hw), hw_meta), Status::Ok);

	std::uint8_t selected = 0u;

	// 1. All four match -> hw_id wins (key 4).
	EXPECT_EQ(
		store.select_tx_key(KeyPeerContext{ target_id, target_hw, target_tag }, suite, selected),
		Status::Ok);
	EXPECT_EQ(selected, 4u);

	// 2. hw_id doesn't match -> peer_id wins (key 3).
	EXPECT_EQ(
		store.select_tx_key(KeyPeerContext{ target_id, other_hw, target_tag }, suite, selected),
		Status::Ok);
	EXPECT_EQ(selected, 3u);

	// 3. Neither hw_id nor peer_id matches -> tag wins (key 2).
	EXPECT_EQ(
		store.select_tx_key(KeyPeerContext{ other_id, other_hw, target_tag }, suite, selected),
		Status::Ok);
	EXPECT_EQ(selected, 2u);

	// 4. Nothing specific matches (unicast) -> shared wins (key 1).
	EXPECT_EQ(store.select_tx_key(KeyPeerContext{ other_id, other_hw, other_tag }, suite, selected),
	          Status::Ok);
	EXPECT_EQ(selected, 1u);

	// 5. Broadcast with no tag -> shared wins (key 1).
	EXPECT_EQ(store.select_tx_key(KeyPeerContext{ NodeId::broadcast(), {}, 0u }, suite, selected),
	          Status::Ok);
	EXPECT_EQ(selected, 1u);
}

#endif // LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
