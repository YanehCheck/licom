#include <array>
#include <cstddef>
#include <cstdint>

#include <gtest/gtest.h>

#include "licom/config.hpp"
#include "licom/interfaces/key_store.hpp"
#if LICOM_ENABLE_SECURITY
#include "licom/security/key_store.hpp"
#endif

namespace {

	using licom::Status;
	using licom::helpers::Span;
	using licom::interfaces::IKeyStore;
	using licom::interfaces::KeyMetadata;
	using licom::types::NodeId;
	using licom::types::SecuritySuite;

	template <std::size_t N>
	Span<const std::uint8_t> cspan(const std::array<std::uint8_t, N>& a) {
		return Span<const std::uint8_t>(a.data(), a.size());
	}

	template <std::size_t N>
	Span<std::uint8_t> mspan(std::array<std::uint8_t, N>& a) {
		return Span<std::uint8_t>(a.data(), a.size());
	}

	TEST(StaticKeyStore, MetadataDefaultPermitsAnyKnownSuiteAndAnyPeer) {
		const KeyMetadata meta{};
		EXPECT_TRUE(meta.allows(NodeId(0x0001u), SecuritySuite::aes128_gcm_aead(), true));
		EXPECT_TRUE(
			meta.allows(NodeId::solicitation(), SecuritySuite::chacha20_poly1305_aead(), false));
		EXPECT_FALSE(meta.allows(NodeId(0x0001u), SecuritySuite::null(), true));
	}

	TEST(StaticKeyStore, MetadataEnforcesDirectionSuiteAndPeerScope) {
		KeyMetadata meta{};
		meta.allowed_suites =
			static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());
		meta.peer_id = NodeId(0x0042u);
		meta.allow_tx = true;
		meta.allow_rx = false;

		EXPECT_TRUE(meta.allows(NodeId(0x0042u), SecuritySuite::aes128_gcm_aead(), true));
		EXPECT_FALSE(meta.allows(NodeId(0x0042u), SecuritySuite::aes128_gcm_aead(), false));
		EXPECT_FALSE(meta.allows(NodeId(0x0043u), SecuritySuite::aes128_gcm_aead(), true));
		EXPECT_FALSE(meta.allows(NodeId::solicitation(), SecuritySuite::aes128_gcm_aead(), true));
		EXPECT_FALSE(meta.allows(NodeId(0x0042u), SecuritySuite::chacha20_poly1305_aead(), true));
	}

#if LICOM_ENABLE_SECURITY
	TEST(StaticKeyStore, AddFindRemoveAndClear) {
		licom::security::StaticKeyStore store;
		const std::array<std::uint8_t, 16u> k1{
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
			0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
		};

		EXPECT_EQ(store.count(), 0u);
		EXPECT_EQ(store.add_key(1u, cspan(k1)), Status::Ok);
		EXPECT_EQ(store.count(), 1u);
		EXPECT_EQ(store.add_key(1u, cspan(k1)), Status::AlreadyExists);

		std::array<std::uint8_t, IKeyStore::kMaxKeyBytes> out{};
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

		const std::array<std::uint8_t, 16u> valid{1u};
		for (std::size_t i = 0u; i < licom::security::StaticKeyStore::kCapacity; ++i) {
			EXPECT_EQ(store.add_key(static_cast<std::uint8_t>(i), cspan(valid)), Status::Ok);
		}
		EXPECT_EQ(store.add_key(250u, cspan(valid)), Status::NoResources);
	}

	TEST(StaticKeyStore, SelectTxKeyPrefersPeerScopedOverShared) {
		licom::security::StaticKeyStore store;
		const std::array<std::uint8_t, 16u> shared_key{0xAAu};
		const std::array<std::uint8_t, 16u> peer_key{0xBBu};

		KeyMetadata shared_meta{};
		shared_meta.allowed_suites =
			static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());
		EXPECT_EQ(store.add_key(10u, cspan(shared_key), shared_meta), Status::Ok);

		KeyMetadata peer_meta = shared_meta;
		peer_meta.peer_id = NodeId(0x0020u);
		EXPECT_EQ(store.add_key(20u, cspan(peer_key), peer_meta), Status::Ok);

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
#endif

} // namespace
