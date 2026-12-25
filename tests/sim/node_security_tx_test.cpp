#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

#include "licom/config.hpp"
#if LICOM_ENABLE_SECURITY
#include "licom/helpers/nonce.hpp"
#include "licom/security/crc32.hpp"
#include "licom/security/key_store.hpp"
#endif
#include "licom/node.hpp"
#include "licom/wire/message.hpp"
#include "sim/node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_crypto.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {

#if LICOM_ENABLE_SECURITY
	using licom::Node;
	using licom::NodeConfig;
	using licom::RequestOptions;
	using licom::Status;
	using licom::helpers::build_nonce96;
	using licom::helpers::Span;
	using licom::interfaces::KeyMetadata;
	using licom::security::StaticKeyStore;
	using licom::sim::SimClock;
	using licom::sim::SimCryptoBackend;
	using licom::sim::SimNetwork;
	using licom::sim::SimPacket;
	using licom::sim::SimRandom;
	using licom::sim::SimStorage;
	using licom::sim::SimTransport;
	using licom::test::make_quiet_cfg;
	using licom::types::NodeId;
	using licom::types::SecurityPolicy;
	using licom::types::SecuritySuite;
	using licom::types::TopicId;
	using licom::wire::MessageView;

	constexpr std::uint16_t kAllSuitesMask = 0x003Eu; // bits 1..5

	class NodeSecurityTx : public ::testing::Test {
	protected:
		SimClock clock;
		SimRandom rng{0x12345678u};
		SimNetwork net{&clock, &rng};
		std::vector<std::vector<std::uint8_t>> captured;

		void start_capture() {
			captured.clear();
			net.set_drop_predicate([this](const SimPacket& pkt) {
				captured.push_back(pkt.data);
				return false;
			});
		}
	};

	TEST_F(NodeSecurityTx, InitialCryptoSeqHasMsbClearedAndIncrements) {
		start_capture();
		SimTransport& tr = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& rx_tr = net.add_node(SimNetwork::make_addr(2u));
		ASSERT_EQ(rx_tr.join_topic(TopicId(10u)), Status::Ok);
		SimStorage storage;
		struct AllOnesRandom final : licom::interfaces::IRandom {
			Status fill(Span<std::uint8_t> out) override {
				for (std::size_t i = 0u; i < out.size(); ++i) {
					out[i] = 0xFFu;
				}
				return Status::Ok;
			}
		} all_ones_rng;
		SimCryptoBackend crypto;
		StaticKeyStore keys;
		const std::array<std::uint8_t, 16u> k1{1u, 2u, 3u, 4u};
		ASSERT_EQ(keys.add_key(1u, Span<const std::uint8_t>(k1.data(), k1.size())), Status::Ok);

		Node node(tr, clock, storage, all_ones_rng, &crypto, &keys);
		NodeConfig cfg = make_quiet_cfg(NodeId(0x0001u));
		cfg.capabilities.sreq = SecurityPolicy::Confidentiality;
		cfg.capabilities.spref = SecuritySuite::aes128_gcm_aead();
		cfg.capabilities.suite_mask = kAllSuitesMask;
		ASSERT_EQ(node.init(cfg), Status::Ok);

		const std::array<std::uint8_t, 2u> payload{0x11u, 0x22u};
		ASSERT_EQ(node.publish(TopicId(10u), Span<const std::uint8_t>(payload.data(), payload.size())),
		          Status::Ok);
		ASSERT_EQ(node.publish(TopicId(10u), Span<const std::uint8_t>(payload.data(), payload.size())),
		          Status::Ok);

		ASSERT_EQ(captured.size(), 2u);

		MessageView v0{};
		MessageView v1{};
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[0].data(), captured[0].size()), v0),
		          Status::Ok);
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[1].data(), captured[1].size()), v1),
		          Status::Ok);

		ASSERT_TRUE(v0.has_security);
		ASSERT_TRUE(v1.has_security);
		EXPECT_EQ(v0.security.suite, SecuritySuite::aes128_gcm_aead());
		EXPECT_EQ(v0.security.crypto_seq.raw() & 0x80000000u, 0u);
		EXPECT_EQ(v1.security.crypto_seq.raw(),
		          static_cast<std::uint32_t>(v0.security.crypto_seq.raw() + 1u));
	}

#if LICOM_ENABLE_SUITE_CRC32
	TEST_F(NodeSecurityTx, Crc32ProtectsFrameWithoutCryptoBackend) {
		start_capture();
		SimTransport& tr = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& rx_tr = net.add_node(SimNetwork::make_addr(2u));
		ASSERT_EQ(rx_tr.join_topic(TopicId(5u)), Status::Ok);
		SimStorage storage;
		Node node(tr, clock, storage, rng, nullptr, nullptr);
		NodeConfig cfg = make_quiet_cfg(NodeId(0x0001u));
		cfg.capabilities.sreq = SecurityPolicy::Integrity;
		cfg.capabilities.spref = SecuritySuite::crc32_integrity();
		cfg.capabilities.suite_mask = kAllSuitesMask;
		ASSERT_EQ(node.init(cfg), Status::Ok);

		const std::array<std::uint8_t, 3u> payload{0xAAu, 0xBBu, 0xCCu};
		ASSERT_EQ(node.publish(TopicId(5u), Span<const std::uint8_t>(payload.data(), payload.size())),
		          Status::Ok);

		ASSERT_EQ(captured.size(), 1u);
		MessageView view{};
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[0].data(), captured[0].size()), view),
		          Status::Ok);
		ASSERT_TRUE(view.has_security);
		EXPECT_EQ(view.security.suite, SecuritySuite::crc32_integrity());
		EXPECT_EQ(view.security.key_id, 0u);
		EXPECT_EQ(view.security.crypto_seq.raw(), 0u);
		EXPECT_TRUE(licom::security::verify_crc32_tag(view.aad, view.sections, view.tag));
	}
#endif

	TEST_F(NodeSecurityTx, SuiteSelectionRespectsKeyOverridePeerSprefSelfSprefAndSreq) {
		SimTransport& tr_a = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& tr_b = net.add_node(SimNetwork::make_addr(2u));
		ASSERT_EQ(tr_b.join_topic(TopicId(1u)), Status::Ok);
		SimStorage st_a;

		SimCryptoBackend crypto;
		StaticKeyStore keys;
		const std::array<std::uint8_t, 16u> shared_k{0x10u};
		const std::array<std::uint8_t, 16u> override_k{0x20u};
		const std::array<std::uint8_t, 16u> auth_only_k{0x30u};

		KeyMetadata shared_meta{};
		shared_meta.allowed_suites = kAllSuitesMask;
		ASSERT_EQ(keys.add_key(1u, Span<const std::uint8_t>(shared_k.data(), shared_k.size()),
		                       shared_meta),
		          Status::Ok);

		KeyMetadata override_meta{};
		override_meta.allowed_suites =
			static_cast<std::uint16_t>(1u << SecuritySuite::chacha20_poly1305_aead().raw());
		ASSERT_EQ(keys.add_key(7u, Span<const std::uint8_t>(override_k.data(), override_k.size()),
		                       override_meta),
		          Status::Ok);

		KeyMetadata auth_only_meta{};
		auth_only_meta.allowed_suites =
			static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gmac_auth_only().raw());
		ASSERT_EQ(keys.add_key(9u,
		                       Span<const std::uint8_t>(auth_only_k.data(), auth_only_k.size()),
		                       auth_only_meta),
		          Status::Ok);

		// Node A prefers AES-128-GCM AEAD, requires Authenticity.
		Node node_a(tr_a, clock, st_a, rng, &crypto, &keys);
		NodeConfig a_cfg = make_quiet_cfg(NodeId(0x0001u));
		a_cfg.capabilities.sreq = SecurityPolicy::Authenticity;
		a_cfg.capabilities.spref = SecuritySuite::aes128_gcm_aead();
		a_cfg.capabilities.suite_mask = kAllSuitesMask;
		ASSERT_EQ(node_a.init(a_cfg), Status::Ok);

		// Inject Peer B's Advertisement so A learns B's Confidentiality + ChaCha20-Poly1305 spref.
		{
			std::array<std::uint8_t, 64u> buf{};
			licom::wire::MessageBuilder builder(Span<std::uint8_t>(buf.data(), buf.size()));
			licom::wire::CommonHeader hdr{};
			hdr.destination = NodeId::broadcast();
			hdr.sender = NodeId(0x0002u);
			hdr.sequence = licom::types::SequenceNumber(1u);
			hdr.epoch = licom::types::RestartEpoch(1u);
			licom::wire::AdvertisementSection adv{};
			adv.ttl_in_seconds = true;
			adv.ttl = 60u;
			adv.capabilities.sreq = SecurityPolicy::Confidentiality;
			adv.capabilities.spref = SecuritySuite::chacha20_poly1305_aead();
			adv.capabilities.suite_mask = kAllSuitesMask;
			ASSERT_EQ(builder.write_header(hdr), Status::Ok);
			ASSERT_EQ(builder.write_section(adv), Status::Ok);
			ASSERT_EQ(tr_b.send_broadcast(builder.written(),
			                              licom::types::Priority::default_value()),
			          Status::Ok);
			ASSERT_EQ(node_a.poll(), Status::Ok);
		}
		start_capture();

		const std::array<std::uint8_t, 2u> req_payload{0x01u, 0x02u};

		// 1. Key override #9 only allows Auth-Only, which fails peer B's Confidentiality sreq.
		RequestOptions bad_override{};
		bad_override.key_id = 9u;
		EXPECT_EQ(node_a.request(NodeId(0x0002u), licom::types::EndpointId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size()),
		                         nullptr, nullptr, nullptr, nullptr, bad_override),
		          Status::Security);

		// 2. Unknown key override fails with Status::Security.
		RequestOptions missing_override{};
		missing_override.key_id = 99u;
		EXPECT_EQ(node_a.request(NodeId(0x0002u), licom::types::EndpointId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size()),
		                         nullptr, nullptr, nullptr, nullptr, missing_override),
		          Status::Security);

		// 3. Valid key override #7 picks key_id 7 and ChaCha20-Poly1305 AEAD.
		RequestOptions good_override{};
		good_override.key_id = 7u;
		ASSERT_EQ(node_a.request(NodeId(0x0002u), licom::types::EndpointId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size()),
		                         nullptr, nullptr, nullptr, nullptr, good_override),
		          Status::Ok);

		// 4. Without override, peer B's spref (ChaCha20-Poly1305 AEAD) wins over A's spref.
		ASSERT_EQ(node_a.request(NodeId(0x0002u), licom::types::EndpointId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size()),
		                         nullptr),
		          Status::Ok);

		// 5. Broadcast publish has no peer spref, so A's self_spref (AES-128-GCM AEAD) wins.
		ASSERT_EQ(node_a.publish(TopicId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size())),
		          Status::Ok);

		ASSERT_EQ(captured.size(), 3u);

		MessageView v_override{};
		MessageView v_peer_spref{};
		MessageView v_self_spref{};
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[0].data(), captured[0].size()), v_override),
		          Status::Ok);
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[1].data(), captured[1].size()),
					  v_peer_spref),
		          Status::Ok);
		ASSERT_EQ(MessageView::parse_with_suite_tag(
					  Span<const std::uint8_t>(captured[2].data(), captured[2].size()),
					  v_self_spref),
		          Status::Ok);

		EXPECT_EQ(v_override.security.key_id, 7u);
		EXPECT_EQ(v_override.security.suite, SecuritySuite::chacha20_poly1305_aead());

		EXPECT_EQ(v_peer_spref.security.key_id, 1u);
		EXPECT_EQ(v_peer_spref.security.suite, SecuritySuite::chacha20_poly1305_aead());

		EXPECT_EQ(v_self_spref.security.key_id, 1u);
		EXPECT_EQ(v_self_spref.security.suite, SecuritySuite::aes128_gcm_aead());
	}

	TEST_F(NodeSecurityTx, RetransmitIncrementsCryptoSeqAndResealsAead) {
		SimTransport& tr_a = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& tr_b = net.add_node(SimNetwork::make_addr(2u));
		ASSERT_EQ(tr_b.join_topic(TopicId(1u)), Status::Ok);
		SimStorage st_a;

		SimCryptoBackend crypto;
		StaticKeyStore keys;
		const std::array<std::uint8_t, 16u> k1{0x55u};
		ASSERT_EQ(keys.add_key(1u, Span<const std::uint8_t>(k1.data(), k1.size())), Status::Ok);

		Node node_a(tr_a, clock, st_a, rng, &crypto, &keys);
		NodeConfig a_cfg = make_quiet_cfg(NodeId(0x0001u));
		a_cfg.capabilities.sreq = SecurityPolicy::Confidentiality;
		a_cfg.capabilities.spref = SecuritySuite::aes128_gcm_aead();
		a_cfg.capabilities.suite_mask = kAllSuitesMask;
		ASSERT_EQ(node_a.init(a_cfg), Status::Ok);

		// Teach A about peer B.
		{
			std::array<std::uint8_t, 64u> buf{};
			licom::wire::MessageBuilder builder(Span<std::uint8_t>(buf.data(), buf.size()));
			licom::wire::CommonHeader hdr{};
			hdr.destination = NodeId::broadcast();
			hdr.sender = NodeId(0x0002u);
			hdr.sequence = licom::types::SequenceNumber(1u);
			hdr.epoch = licom::types::RestartEpoch(1u);
			licom::wire::AdvertisementSection adv{};
			adv.ttl_in_seconds = true;
			adv.ttl = 60u;
			adv.capabilities.suite_mask = kAllSuitesMask;
			ASSERT_EQ(builder.write_header(hdr), Status::Ok);
			ASSERT_EQ(builder.write_section(adv), Status::Ok);
			ASSERT_EQ(tr_b.send_broadcast(builder.written(),
			                              licom::types::Priority::default_value()),
			          Status::Ok);
			ASSERT_EQ(node_a.poll(), Status::Ok);
		}
		start_capture();

		const std::array<std::uint8_t, 3u> req_payload{0xDEu, 0xADu, 0xBEu};
		ASSERT_EQ(node_a.request(NodeId(0x0002u), licom::types::EndpointId(1u),
		                         Span<const std::uint8_t>(req_payload.data(), req_payload.size()),
		                         nullptr),
		          Status::Ok);

		// Advance clock past initial RTO (100 ms) to trigger retransmission.
		clock.advance_ms(101u);
		node_a.tick();

		ASSERT_EQ(captured.size(), 2u);

		std::vector<std::uint8_t> f0 = captured[0];
		std::vector<std::uint8_t> f1 = captured[1];
		MessageView v0{};
		MessageView v1{};
		ASSERT_EQ(MessageView::parse_with_suite_tag(Span<const std::uint8_t>(f0.data(), f0.size()),
		                                            v0),
		          Status::Ok);
		ASSERT_EQ(MessageView::parse_with_suite_tag(Span<const std::uint8_t>(f1.data(), f1.size()),
		                                            v1),
		          Status::Ok);

		EXPECT_EQ(v1.security.crypto_seq.raw(),
		          static_cast<std::uint32_t>(v0.security.crypto_seq.raw() + 1u));

		// Both frames must decrypt and authenticate cleanly with their respective crypto_seq nonces.
		const auto nonce0 = build_nonce96(v0.header.sender, v0.header.destination, v0.header.epoch,
		                                  v0.security.crypto_seq);
		const auto nonce1 = build_nonce96(v1.header.sender, v1.header.destination, v1.header.epoch,
		                                  v1.security.crypto_seq);
		const std::size_t tag_len = v0.security.suite.tag_length();
		ASSERT_EQ(crypto.open(v0.security.suite, v0.security.key_id,
		                      Span<const std::uint8_t>(nonce0.data(), nonce0.size()), v0.aad,
		                      Span<std::uint8_t>(f0.data() + 14u, f0.size() - 14u - tag_len),
		                      v0.tag),
		          Status::Ok);
		ASSERT_EQ(crypto.open(v1.security.suite, v1.security.key_id,
		                      Span<const std::uint8_t>(nonce1.data(), nonce1.size()), v1.aad,
		                      Span<std::uint8_t>(f1.data() + 14u, f1.size() - 14u - tag_len),
		                      v1.tag),
		          Status::Ok);

		// Decrypted plaintext sections of both frames must be identical.
		EXPECT_EQ(std::vector<std::uint8_t>(f0.begin() + 14, f0.end() - tag_len),
		          std::vector<std::uint8_t>(f1.begin() + 14, f1.end() - tag_len));
	}
#endif

} // namespace
