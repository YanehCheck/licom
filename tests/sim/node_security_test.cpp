#include <gtest/gtest.h>

#include "licom/config.hpp"


#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <vector>

#include "licom/helpers/nonce.hpp"
#include "licom/interfaces/crypto.hpp"
#include "licom/node.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

#if LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#include "licom/security/key_store.hpp"

#if LICOM_ENABLE_SUITE_CRC32
#include "licom/security/crc32.hpp"
#endif

#if defined(LICOM_TEST_WITH_MBEDTLS) && LICOM_TEST_WITH_MBEDTLS
#include "licom/mbedtls_crypto.hpp"
#else
#include "sim/sim_crypto.hpp"
#endif

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;
	using namespace licom::wire;

	using Bytes = helpers::Span<const std::uint8_t>;

#if defined(LICOM_TEST_WITH_MBEDTLS) && LICOM_TEST_WITH_MBEDTLS
	inline constexpr bool kUsingMbedTls = true;
#else
	inline constexpr bool kUsingMbedTls = false;
#endif

	inline constexpr std::uint8_t kSuiteNone = 0u;
	inline constexpr std::uint8_t kSuiteCrc32Checksum = 1u;
	inline constexpr std::uint8_t kSuiteChaChaAuthOnly = 2u;
	inline constexpr std::uint8_t kSuiteAes128Gmac = 3u;
	inline constexpr std::uint8_t kSuiteChaChaAead = 4u;
	inline constexpr std::uint8_t kSuiteAes128Gcm = 5u;

	inline constexpr std::uint16_t kMaskCrc32 =
		static_cast<std::uint16_t>(1u << kSuiteCrc32Checksum);
	inline constexpr std::uint16_t kMaskChaChaAuth =
		static_cast<std::uint16_t>(1u << kSuiteChaChaAuthOnly);
	inline constexpr std::uint16_t kMaskAesGmac =
		static_cast<std::uint16_t>(1u << kSuiteAes128Gmac);
	inline constexpr std::uint16_t kMaskChaChaAead =
		static_cast<std::uint16_t>(1u << kSuiteChaChaAead);
	inline constexpr std::uint16_t kMaskAesGcm = static_cast<std::uint16_t>(1u << kSuiteAes128Gcm);
	inline constexpr std::uint16_t kAllSuitesMask = 0x003Eu;

	constexpr std::array<std::uint8_t, 16u> kAes128Key{
		0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
		0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 0x10u,
	};

	constexpr std::array<std::uint8_t, 16u> kAltAes128Key{
		0xFEu, 0xEDu, 0xFAu, 0xCEu, 0xCAu, 0xFEu, 0xBAu, 0xBEu,
		0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u,
	};

	constexpr std::array<std::uint8_t, 32u> kChaCha256Key{
		0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u, 0x19u, 0x1Au,
		0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu, 0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u,
		0x26u, 0x27u, 0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu,
	};

	constexpr std::array<std::uint8_t, 32u> kAltChaCha256Key{
		0xA0u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u, 0xA7u, 0xA8u, 0xA9u, 0xAAu,
		0xABu, 0xACu, 0xADu, 0xAEu, 0xAFu, 0xB0u, 0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u,
		0xB6u, 0xB7u, 0xB8u, 0xB9u, 0xBAu, 0xBBu, 0xBCu, 0xBDu, 0xBEu, 0xBFu,
	};

	constexpr std::array<std::uint8_t, 8u> kSecretMarker{
		'S', 'E', 'C', 'R', 'E', 'T', '!', 'Z',
	};

	[[nodiscard]] SecuritySuite make_suite(std::uint8_t raw) {
		return SecuritySuite(raw);
	}

	[[nodiscard]] bool is_chacha_suite(std::uint8_t raw) {
		return raw == kSuiteChaChaAuthOnly || raw == kSuiteChaChaAead;
	}

	[[nodiscard]] bool contains_subseq(const std::vector<std::uint8_t>& haystack, Bytes needle) {
		if (needle.size() == 0u || haystack.size() < needle.size()) {
			return false;
		}
		const auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end());
		return it != haystack.end();
	}

	struct BackendHolder {
#if defined(LICOM_TEST_WITH_MBEDTLS) && LICOM_TEST_WITH_MBEDTLS
		backends::MbedTlsCryptoBackend backend;
		explicit BackendHolder(const interfaces::IKeyStore& keys) : backend(keys) {}
#else
		SimCryptoBackend backend;
		explicit BackendHolder(const interfaces::IKeyStore&) {}
#endif
	};

	struct CryptoCall {
		bool is_seal = false;
		SecuritySuite suite{};
		std::uint8_t key_id = 0u;
		std::vector<std::uint8_t> nonce;
		std::vector<std::uint8_t> aad;
		std::size_t payload_len = 0u;
		std::vector<std::uint8_t> tag;
		std::vector<std::uint8_t> payload;
		Status result = Status::Ok;
	};

	class SpyCryptoBackend final : public interfaces::ICryptoBackend {
	public:
		explicit SpyCryptoBackend(interfaces::ICryptoBackend& inner) : inner_(inner) {}

		std::size_t seal_calls = 0u;
		std::size_t open_calls = 0u;
		std::size_t seal_failures = 0u;
		std::size_t open_failures = 0u;
		std::size_t fail_on_seal_call = 0u; // 1-indexed; 0 = disabled
		bool force_unsupported = false;
		std::vector<CryptoCall> records;

		void reset_stats() {
			seal_calls = 0u;
			open_calls = 0u;
			seal_failures = 0u;
			open_failures = 0u;
			records.clear();
		}

		[[nodiscard]] std::vector<CryptoCall> seal_records() const {
			std::vector<CryptoCall> out;
			for (const CryptoCall& c : records) {
				if (c.is_seal) {
					out.push_back(c);
				}
			}
			return out;
		}

		[[nodiscard]] std::vector<CryptoCall> open_records() const {
			std::vector<CryptoCall> out;
			for (const CryptoCall& c : records) {
				if (!c.is_seal) {
					out.push_back(c);
				}
			}
			return out;
		}

		[[nodiscard]] bool supports(SecuritySuite suite) const noexcept override {
			if (force_unsupported) {
				return false;
			}
			return inner_.supports(suite);
		}

		[[nodiscard]] Status seal(SecuritySuite suite, std::uint8_t key_id, Bytes nonce, Bytes aad,
		                          helpers::Span<std::uint8_t> payload,
		                          helpers::Span<std::uint8_t> tag_out) override {
			++seal_calls;
			CryptoCall rec{};
			rec.is_seal = true;
			rec.suite = suite;
			rec.key_id = key_id;
			rec.nonce.assign(nonce.begin(), nonce.end());
			rec.aad.assign(aad.begin(), aad.end());
			rec.payload_len = payload.size();

			if (fail_on_seal_call != 0u && seal_calls == fail_on_seal_call) {
				rec.result = Status::Security;
				++seal_failures;
				records.push_back(std::move(rec));
				return Status::Security;
			}

			rec.result = inner_.seal(suite, key_id, nonce, aad, payload, tag_out);
			if (rec.result != Status::Ok) {
				++seal_failures;
			}
			else {
				rec.tag.assign(tag_out.begin(), tag_out.end());
			}
			records.push_back(std::move(rec));
			return rec.result;
		}

		[[nodiscard]] Status open(SecuritySuite suite, std::uint8_t key_id, Bytes nonce, Bytes aad,
		                          helpers::Span<std::uint8_t> payload, Bytes tag) override {
			++open_calls;
			CryptoCall rec{};
			rec.is_seal = false;
			rec.suite = suite;
			rec.key_id = key_id;
			rec.nonce.assign(nonce.begin(), nonce.end());
			rec.aad.assign(aad.begin(), aad.end());
			rec.payload_len = payload.size();
			rec.tag.assign(tag.begin(), tag.end());

			rec.result = inner_.open(suite, key_id, nonce, aad, payload, tag);
			if (rec.result != Status::Ok) {
				++open_failures;
			}
			else {
				rec.payload.assign(payload.begin(), payload.end());
			}
			records.push_back(std::move(rec));
			return rec.result;
		}

	private:
		interfaces::ICryptoBackend& inner_;
	};

	struct EchoState {
		std::size_t calls = 0u;
		std::vector<std::uint8_t> last_payload;
	};

	ResponseStatus echo_handler(Bytes payload, helpers::Span<std::uint8_t> out,
	                            std::size_t& out_len, const RequestRxContext& ctx) {
		if (ctx.user_ctx != nullptr) {
			auto* st = static_cast<EchoState*>(ctx.user_ctx);
			++st->calls;
			st->last_payload.assign(payload.begin(), payload.end());
		}
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	struct RespCapture {
		bool got_response = false;
		bool got_failure = false;
		std::size_t responses = 0u;
		std::size_t failures = 0u;
		ResponseStatus status{};
		NackReason fail_reason{};
		std::vector<std::uint8_t> payload;

		static void on_response(ResponseStatus status, Bytes payload,
		                        const ResponseRxContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			self->got_response = true;
			++self->responses;
			self->status = status;
			self->payload.assign(payload.begin(), payload.end());
		}

		static void on_failure(NackReason reason, const RequestFailureContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			self->got_failure = true;
			++self->failures;
			self->fail_reason = reason;
		}
	};

	class NodeSecurity : public ::testing::Test {
	protected:
		SimClock clk;
		SimRandom rng{ 701u };
		SimNetwork net{ &clk, &rng };
		SimStorage st_a;
		SimStorage st_b;
		SimStorage st_c;
		EchoState echo_a;
		EchoState echo_b;
		EchoState echo_c;
		std::array<state::EndpointEntry, 1u> ep_a{};
		std::array<state::EndpointEntry, 1u> ep_b{};
		std::array<state::EndpointEntry, 1u> ep_c{};

		static NodeConfig make_sec_cfg(NodeId id, SecurityPolicy sreq, SecuritySuite spref,
		                               std::uint16_t suites = kAllSuitesMask) {
			NodeConfig cfg = make_quiet_cfg(id);
			cfg.capabilities.sreq = sreq;
			cfg.capabilities.spref = spref;
			cfg.capabilities.suite_mask = suites;
			return cfg;
		}

	static void set_static_key_for_suite(security::StaticKeyStore& store, std::uint8_t key_id,
		                                     std::uint8_t suite_raw,
		                                     const interfaces::KeyMetadata& meta = {}) {
			if (suite_raw == kSuiteCrc32Checksum || suite_raw == kSuiteNone) {
				return;
			}
			if (key_id == 1u) {
				static constexpr security::KeyEntry kAesEntry =
					security::make_key_entry(1u, kAes128Key);
				static constexpr security::KeyEntry kChaChaEntry =
					security::make_key_entry(1u, kChaCha256Key);
				if (is_chacha_suite(suite_raw)) {
					store.set_keys(helpers::Span<const security::KeyEntry>(&kChaChaEntry, 1u));
				}
				else {
					store.set_keys(helpers::Span<const security::KeyEntry>(&kAesEntry, 1u));
				}
				return;
			}
			if (key_id == 7u) {
				static constexpr security::KeyEntry kAesEntry7 =
					security::make_key_entry(7u, kAes128Key);
				static constexpr security::KeyEntry kChaChaEntry7 =
					security::make_key_entry(7u, kChaCha256Key);
				if (is_chacha_suite(suite_raw)) {
					store.set_keys(helpers::Span<const security::KeyEntry>(&kChaChaEntry7, 1u));
				}
				else {
					store.set_keys(helpers::Span<const security::KeyEntry>(&kAesEntry7, 1u));
				}
				return;
			}
			// Fallback for custom key_id / metadata (requires kDynamicCapacity >= 1).
			if (is_chacha_suite(suite_raw)) {
				ASSERT_EQ(store.add_key(key_id, as_bytes(kChaCha256Key), meta), Status::Ok);
			}
			else {
				ASSERT_EQ(store.add_key(key_id, as_bytes(kAes128Key), meta), Status::Ok);
			}
		}

	static void add_key_for_suite(security::StaticKeyStore& store, std::uint8_t key_id,
		                              std::uint8_t suite_raw,
		                              const interfaces::KeyMetadata& meta = {}) {
			if (suite_raw == kSuiteCrc32Checksum || suite_raw == kSuiteNone) {
				return;
			}
			if (is_chacha_suite(suite_raw)) {
				ASSERT_EQ(store.add_key(key_id, as_bytes(kChaCha256Key), meta), Status::Ok);
			}
			else {
				ASSERT_EQ(store.add_key(key_id, as_bytes(kAes128Key), meta), Status::Ok);
			}
		}

		void bind_echo(licom::Node& node, std::array<state::EndpointEntry, 1u>& slot,
		               EchoState& st) {
			slot[0] = LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler, &st);
			node.set_message_endpoints(helpers::Span<const state::EndpointEntry>(slot.data(), 1u));
		}

		static void exchange_adv(licom::Node& a, licom::Node& b) {
			ASSERT_EQ(a.advertise(60u), Status::Ok);
			ASSERT_EQ(b.advertise(60u), Status::Ok);
			ASSERT_EQ(a.poll(), Status::Ok);
			ASSERT_EQ(b.poll(), Status::Ok);
		}

		void capture_next_frame(std::vector<std::uint8_t>& out, bool drop) {
			out.clear();
			net.set_drop_predicate([&out, drop](const SimPacket& pkt) {
				if (out.empty()) {
					out = pkt.data;
					return drop;
				}
				return false;
			});
		}

		void clear_hook() {
			net.set_drop_predicate(nullptr);
		}

		static void send_unprotected_request(SimTransport& tr, NodeId sender, NodeId dest,
		                                     std::uint16_t dest_addr, SequenceNumber seq,
		                                     RestartEpoch epoch,
		                                     TransactionId tx_id = TransactionId(1u)) {
			std::array<std::uint8_t, 64u> buf{};
			MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			CommonHeader hdr{};
			hdr.destination = dest;
			hdr.sender = sender;
			hdr.sequence = seq;
			hdr.epoch = epoch;
			hdr.ack_requested = true;
			RequestSection req{};
			req.srv = ApplicationService::message();
			req.tx_id = tx_id;
			req.endpoint_id = EndpointId(1u);
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			ASSERT_EQ(mb.write_section(req), Status::Ok);
			ASSERT_EQ(tr.send_unicast(SimNetwork::make_addr(dest_addr), mb.written(),
			                          Priority::default_value()),
			          Status::Ok);
		}

		static void expect_security_nack(SimTransport& tr, bool expect_protected) {
			std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx{};
			std::size_t rx_len = 0u;
			state::LinkAddress src{};
			ASSERT_EQ(tr.receive(helpers::Span<std::uint8_t>(rx.data(), rx.size()), rx_len, src),
			          Status::Ok);
			MessageView view{};
			ASSERT_EQ(MessageView::parse_with_suite_tag(
						  helpers::Span<const std::uint8_t>(rx.data(), rx_len), view),
			          Status::Ok);
			EXPECT_EQ(view.has_security, expect_protected);
			SectionIterator it(view.sections);
			ParsedSection sec{};
			ASSERT_EQ(it.next(sec), Status::Ok);
			ASSERT_EQ(sec.type, SectionType::Ack);
			EXPECT_TRUE(sec.data.ack.nack);
			EXPECT_EQ(sec.data.ack.reason, NackReason::security());
		}

		void run_keyed_roundtrip_check(std::uint8_t suite_raw, SecurityPolicy policy,
		                               bool expect_plaintext_on_wire) {
			auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
			auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

			security::StaticKeyStore keys_a;
			security::StaticKeyStore keys_b;
			set_static_key_for_suite(keys_a, 1u, suite_raw);
			set_static_key_for_suite(keys_b, 1u, suite_raw);

			BackendHolder bh_a(keys_a);
			BackendHolder bh_b(keys_b);
			SpyCryptoBackend spy_a(bh_a.backend);
			SpyCryptoBackend spy_b(bh_b.backend);

			licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
			licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);

			const std::uint16_t mask = static_cast<std::uint16_t>(1u << suite_raw);
			ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), policy, make_suite(suite_raw), mask)),
			          Status::Ok);
			ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), policy, make_suite(suite_raw), mask)),
			          Status::Ok);
			bind_echo(server, ep_b, echo_b);

			exchange_adv(client, server);
			ASSERT_NE(client.state().peers.find(NodeId(2u)), nullptr);
			ASSERT_NE(server.state().peers.find(NodeId(1u)), nullptr);

			spy_a.reset_stats();
			spy_b.reset_stats();

			std::vector<std::uint8_t> wire;
			capture_next_frame(wire, false);

			RespCapture cap;
			RequestOptions opts{};
			opts.user_ctx = &cap;
			ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
			                         &RespCapture::on_response, &RespCapture::on_failure, opts),
			          Status::Ok);
			clear_hook();

			ASSERT_EQ(server.poll(), Status::Ok);
			ASSERT_EQ(client.poll(), Status::Ok);

			EXPECT_TRUE(cap.got_response);
			EXPECT_FALSE(cap.got_failure);
			EXPECT_EQ(cap.status, ResponseStatus::ok());
			EXPECT_EQ(echo_b.calls, 1u);
			ASSERT_EQ(cap.payload.size(), kSecretMarker.size());
			EXPECT_TRUE(std::equal(cap.payload.begin(), cap.payload.end(), kSecretMarker.begin()));

			ASSERT_FALSE(wire.empty());
			MessageView view{};
			ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(wire.data(), wire.size()), view),
			          Status::Ok);
			EXPECT_TRUE(view.has_security);

			if (expect_plaintext_on_wire) {
				EXPECT_TRUE(contains_subseq(wire, as_bytes(kSecretMarker)));
			}
			else if constexpr (kUsingMbedTls) {
				EXPECT_FALSE(contains_subseq(wire, as_bytes(kSecretMarker)));
			}

			EXPECT_GE(spy_a.seal_calls, 1u);
			EXPECT_GE(spy_b.open_calls, 1u);
			EXPECT_EQ(spy_a.seal_records().front().suite.raw(), suite_raw);
			EXPECT_EQ(spy_b.open_records().front().suite.raw(), suite_raw);
			EXPECT_EQ(spy_a.open_failures, 0u);
			EXPECT_EQ(spy_b.open_failures, 0u);
		}

		void run_direct_backend_check(std::uint8_t suite_raw, bool expect_confidential) {
			security::StaticKeyStore keys;
			set_static_key_for_suite(keys, 7u, suite_raw);
			BackendHolder bh(keys);
			interfaces::ICryptoBackend& backend = bh.backend;

			ASSERT_TRUE(backend.supports(make_suite(suite_raw)));

			const std::array<std::uint8_t, 12u> nonce{
				0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u, 0x09u, 0x0Au, 0x0Bu,
			};
			const std::array<std::uint8_t, 10u> aad{
				0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0x10u, 0x20u, 0x30u, 0x40u, 0x50u,
			};
			const std::vector<std::uint8_t> original(kSecretMarker.begin(), kSecretMarker.end());

			std::vector<std::uint8_t> buf = original;
			std::array<std::uint8_t, 16u> tag{};
			ASSERT_EQ(backend.seal(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>(buf.data(), buf.size()),
			                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
			          Status::Ok);

			if (expect_confidential) {
				if constexpr (kUsingMbedTls) {
					EXPECT_NE(buf, original);
				}
			}
			else {
				EXPECT_EQ(buf, original);
			}

			// Tampered tag must fail open.
			auto bad_tag = tag;
			bad_tag[0] ^= 0x01u;
			auto copy_buf = buf;
			EXPECT_NE(backend.open(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>(copy_buf.data(), copy_buf.size()),
			                       as_bytes(bad_tag)),
			          Status::Ok);

			// Tampered AAD must fail open.
			auto bad_aad = aad;
			bad_aad[3] ^= 0x80u;
			copy_buf = buf;
			EXPECT_NE(backend.open(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(bad_aad),
			                       helpers::Span<std::uint8_t>(copy_buf.data(), copy_buf.size()),
			                       as_bytes(tag)),
			          Status::Ok);

			// Tampered payload/ciphertext must fail open.
			copy_buf = buf;
			copy_buf[0] ^= 0x04u;
			EXPECT_NE(backend.open(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>(copy_buf.data(), copy_buf.size()),
			                       as_bytes(tag)),
			          Status::Ok);

			// Valid open restores exact original plaintext.
			ASSERT_EQ(backend.open(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>(buf.data(), buf.size()),
			                       as_bytes(tag)),
			          Status::Ok);
			EXPECT_EQ(buf, original);

			// Empty payload must also round-trip cleanly.
			std::array<std::uint8_t, 16u> empty_tag{};
			ASSERT_EQ(backend.seal(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>{},
			                       helpers::Span<std::uint8_t>(empty_tag.data(), empty_tag.size())),
			          Status::Ok);
			ASSERT_EQ(backend.open(make_suite(suite_raw), 7u, as_bytes(nonce), as_bytes(aad),
			                       helpers::Span<std::uint8_t>{}, as_bytes(empty_tag)),
			          Status::Ok);
		}

		void run_every_byte_flip_attack(std::uint8_t suite_raw, SecurityPolicy policy) {
			auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
			auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

			security::StaticKeyStore keys_a;
			security::StaticKeyStore keys_b;
			set_static_key_for_suite(keys_a, 1u, suite_raw);
			set_static_key_for_suite(keys_b, 1u, suite_raw);

			BackendHolder bh_a(keys_a);
			BackendHolder bh_b(keys_b);

			licom::Node client(tr_a, clk, st_a, rng,
			                   suite_raw == kSuiteCrc32Checksum ? nullptr : &bh_a.backend,
			                   suite_raw == kSuiteCrc32Checksum ? nullptr : &keys_a);
			licom::Node server(tr_b, clk, st_b, rng,
			                   suite_raw == kSuiteCrc32Checksum ? nullptr : &bh_b.backend,
			                   suite_raw == kSuiteCrc32Checksum ? nullptr : &keys_b);

			const std::uint16_t mask = static_cast<std::uint16_t>(1u << suite_raw);
			ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), policy, make_suite(suite_raw), mask)),
			          Status::Ok);
			ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), policy, make_suite(suite_raw), mask)),
			          Status::Ok);
			bind_echo(server, ep_b, echo_b);

			exchange_adv(client, server);

			std::vector<std::uint8_t> captured;
			capture_next_frame(captured, true);

			RespCapture cap;
			RequestOptions opts{};
			opts.user_ctx = &cap;
			ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
			                         &RespCapture::on_response, &RespCapture::on_failure, opts),
			          Status::Ok);
			clear_hook();
			ASSERT_FALSE(captured.empty());

			for (std::size_t i = 0u; i < captured.size(); ++i) {
				std::vector<std::uint8_t> mutated = captured;
				mutated[i] ^= 0x01u;
				ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
				                            Bytes(mutated.data(), mutated.size()),
				                            Priority::default_value()),
				          Status::Ok);
				ASSERT_EQ(server.poll(), Status::Ok);
				tr_a.clear_rx();
				EXPECT_EQ(echo_b.calls, 0u) << "Flipped byte index " << i << " was accepted";
			}
		}
	};

} // namespace

TEST_F(NodeSecurity, Crc32RoundTrip) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node client(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	exchange_adv(client, server);

	std::vector<std::uint8_t> wire;
	capture_next_frame(wire, false);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);
	EXPECT_EQ(cap.status, ResponseStatus::ok());
	EXPECT_EQ(echo_b.calls, 1u);
	ASSERT_EQ(cap.payload.size(), kSecretMarker.size());
	EXPECT_TRUE(std::equal(cap.payload.begin(), cap.payload.end(), kSecretMarker.begin()));

	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(wire.data(), wire.size()), view), Status::Ok);
	EXPECT_TRUE(view.has_security);
	EXPECT_TRUE(contains_subseq(wire, as_bytes(kSecretMarker)));
}

TEST_F(NodeSecurity, ChaCha20Poly1305AuthOnlyRoundTrip) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY);
	run_keyed_roundtrip_check(kSuiteChaChaAuthOnly, SecurityPolicy::Integrity, true);
}

TEST_F(NodeSecurity, Aes128GmacAuthOnlyRoundTrip) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY);
	run_keyed_roundtrip_check(kSuiteAes128Gmac, SecurityPolicy::Integrity, true);
}

TEST_F(NodeSecurity, ChaCha20Poly1305AeadRoundTrip) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	run_keyed_roundtrip_check(kSuiteChaChaAead, SecurityPolicy::Confidentiality, false);
}

TEST_F(NodeSecurity, Aes128GcmAeadRoundTrip) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	run_keyed_roundtrip_check(kSuiteAes128Gcm, SecurityPolicy::Confidentiality, false);
}

TEST_F(NodeSecurity, DirectBackendChaCha20AuthOnly) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY);
	run_direct_backend_check(kSuiteChaChaAuthOnly, false);
}

TEST_F(NodeSecurity, DirectBackendAes128GmacAuthOnly) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY);
	run_direct_backend_check(kSuiteAes128Gmac, false);
}

TEST_F(NodeSecurity, DirectBackendChaCha20Aead) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	run_direct_backend_check(kSuiteChaChaAead, true);
}

TEST_F(NodeSecurity, DirectBackendAes128GcmAead) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	run_direct_backend_check(kSuiteAes128Gcm, true);
}

TEST_F(NodeSecurity, DirectBackendRejectsBadSizesAndKeys) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	if constexpr (!kUsingMbedTls) {
		GTEST_SKIP() << "Strict key/nonce/tag size enforcement requires Mbed TLS backend";
	}

	security::StaticKeyStore keys;
	LICOM_DEFINE_KEYS(keys, LICOM_DEFINE_KEY(1u, kAes128Key), LICOM_DEFINE_KEY(2u, kChaCha256Key));

	BackendHolder bh(keys);
	interfaces::ICryptoBackend& backend = bh.backend;

	std::array<std::uint8_t, 12u> nonce{};
	std::array<std::uint8_t, 11u> short_nonce{};
	std::array<std::uint8_t, 13u> long_nonce{};
	std::array<std::uint8_t, 16u> tag{};
	std::array<std::uint8_t, 15u> short_tag{};
	std::array<std::uint8_t, 4u> pt{ 1u, 2u, 3u, 4u };
	std::array<std::uint8_t, 4u> aad{ 9u, 8u, 7u, 6u };

	// Wrong key length for AES-128 (passed 32B ChaCha key) and ChaCha20 (passed 16B AES key).
	EXPECT_NE(backend.seal(make_suite(kSuiteAes128Gcm), 2u, as_bytes(nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);
	EXPECT_NE(backend.seal(make_suite(kSuiteChaChaAead), 1u, as_bytes(nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);

	// Wrong nonce lengths.
	EXPECT_NE(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(short_nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);
	EXPECT_NE(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(long_nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);

	// Wrong tag length.
	EXPECT_NE(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(short_tag.data(), short_tag.size())),
	          Status::Ok);

	// Unknown key_id.
	EXPECT_NE(backend.seal(make_suite(kSuiteAes128Gcm), 99u, as_bytes(nonce), as_bytes(aad),
	                       helpers::Span<std::uint8_t>(pt.data(), pt.size()),
	                       helpers::Span<std::uint8_t>(tag.data(), tag.size())),
	          Status::Ok);
}

TEST_F(NodeSecurity, DirectBackendUnsupportedSuitesAndDeterminism) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	security::StaticKeyStore keys;
	LICOM_DEFINE_KEYS(keys, LICOM_DEFINE_KEY(1u, kAes128Key));
	BackendHolder bh(keys);
	interfaces::ICryptoBackend& backend = bh.backend;

	EXPECT_FALSE(backend.supports(make_suite(kSuiteNone)));
	EXPECT_FALSE(backend.supports(make_suite(kSuiteCrc32Checksum)));
	EXPECT_FALSE(backend.supports(make_suite(0x0Fu)));

	const std::array<std::uint8_t, 12u> nonce{ 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u };
	const std::array<std::uint8_t, 4u> aad1{ 0x01u, 0x02u, 0x03u, 0x04u };
	const std::array<std::uint8_t, 4u> aad2{ 0x01u, 0x02u, 0x03u, 0x05u };
	std::array<std::uint8_t, 4u> p1{ 0x10u, 0x20u, 0x30u, 0x40u };
	std::array<std::uint8_t, 4u> p2 = p1;
	std::array<std::uint8_t, 4u> p3 = p1;
	std::array<std::uint8_t, 16u> t1{};
	std::array<std::uint8_t, 16u> t2{};
	std::array<std::uint8_t, 16u> t3{};

	EXPECT_NE(backend.seal(make_suite(0x0Fu), 1u, as_bytes(nonce), as_bytes(aad1),
	                       helpers::Span<std::uint8_t>(p1.data(), p1.size()),
	                       helpers::Span<std::uint8_t>(t1.data(), t1.size())),
	          Status::Ok);

	ASSERT_EQ(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(nonce), as_bytes(aad1),
	                       helpers::Span<std::uint8_t>(p1.data(), p1.size()),
	                       helpers::Span<std::uint8_t>(t1.data(), t1.size())),
	          Status::Ok);
	ASSERT_EQ(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(nonce), as_bytes(aad1),
	                       helpers::Span<std::uint8_t>(p2.data(), p2.size()),
	                       helpers::Span<std::uint8_t>(t2.data(), t2.size())),
	          Status::Ok);
	ASSERT_EQ(backend.seal(make_suite(kSuiteAes128Gcm), 1u, as_bytes(nonce), as_bytes(aad2),
	                       helpers::Span<std::uint8_t>(p3.data(), p3.size()),
	                       helpers::Span<std::uint8_t>(t3.data(), t3.size())),
	          Status::Ok);

	EXPECT_EQ(p1, p2);
	EXPECT_EQ(t1, t2);
	EXPECT_NE(t1, t3);
}

TEST_F(NodeSecurity, CryptoSeqMonotonicAcrossRequests) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	for (std::uint8_t i = 0u; i < 6u; ++i) {
		const std::array<std::uint8_t, 1u> data{ i };
		RespCapture cap;
		RequestOptions opts{};
		opts.user_ctx = &cap;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(data),
		                         &RespCapture::on_response, &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
		EXPECT_TRUE(cap.got_response);
	}

	const auto seals = spy_a.seal_records();
	ASSERT_GE(seals.size(), 6u);
	std::set<std::vector<std::uint8_t>> seen;
	for (const auto& rec : seals) {
		EXPECT_TRUE(seen.insert(rec.nonce).second);
	}
	EXPECT_EQ(echo_b.calls, 6u);
}

TEST_F(NodeSecurity, CryptoSeqRetransmitUsesFreshSequence) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	// Drop the initial attempt so tick() must retransmit and re-seal.
	std::vector<std::uint8_t> first_tx;
	capture_next_frame(first_tx, true);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_FALSE(first_tx.empty());

	for (int step = 0; step < 200 && !cap.got_response; ++step) {
		clk.advance_ms(50u);
		client.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	EXPECT_TRUE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);
	EXPECT_EQ(echo_b.calls, 1u);

	const auto seals = spy_a.seal_records();
	ASSERT_GE(seals.size(), 2u);
	EXPECT_NE(seals[0].nonce, seals[1].nonce);
}

TEST_F(NodeSecurity, ReplayExactDuplicateRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, false);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 1u);

	// Replay twice.
	for (int i = 0; i < 2; ++i) {
		ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
		                            Bytes(captured.data(), captured.size()),
		                            Priority::default_value()),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
	}
	EXPECT_EQ(echo_b.calls, 1u);
}

TEST_F(NodeSecurity, ReplayOldFramesAfterLaterFramesRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> first_frame;
	capture_next_frame(first_frame, false);
	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	for (int i = 0; i < 4; ++i) {
		RespCapture c;
		RequestOptions opts{};
		opts.user_ctx = &c;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
		                         &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}
	ASSERT_EQ(echo_b.calls, 5u);

	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(first_frame.data(), first_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 5u);
}

TEST_F(NodeSecurity, ReplayOutOfOrderWithinWindowAccepted) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::vector<std::uint8_t>> frames;
	net.set_drop_predicate([&frames](const SimPacket& pkt) {
		frames.push_back(pkt.data);
		return true;
	});

	std::array<RespCapture, 4u> caps{};
	for (std::uint8_t i = 0u; i < 4u; ++i) {
		const std::array<std::uint8_t, 1u> payload{ i };
		RequestOptions opts{};
		opts.user_ctx = &caps[i];
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(payload),
		                         &RespCapture::on_response, &RespCapture::on_failure, opts),
		          Status::Ok);
	}
	clear_hook();
	ASSERT_EQ(frames.size(), 4u);

	// Deliver out of order: 3, 1, 2, 0.
	const std::array<std::size_t, 4u> order{ 3u, 1u, 2u, 0u };
	for (std::size_t idx : order) {
		ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
		                            Bytes(frames[idx].data(), frames[idx].size()),
		                            Priority::default_value()),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	EXPECT_EQ(echo_b.calls, 4u);
	for (const auto& c : caps) {
		EXPECT_TRUE(c.got_response);
		EXPECT_FALSE(c.got_failure);
	}

	// Replaying every one of them must now be rejected.
	for (const auto& f : frames) {
		ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(f.data(), f.size()),
		                            Priority::default_value()),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
	}
	EXPECT_EQ(echo_b.calls, 4u);
}

TEST_F(NodeSecurity, ReplayBeyondWindowRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	// Capture and drop the very first frame (never seen by server).
	std::vector<std::uint8_t> old_frame;
	capture_next_frame(old_frame, true);
	RespCapture dropped_cap;
	RequestOptions opts{};
	opts.user_ctx = &dropped_cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_FALSE(old_frame.empty());

	// Advance well past a 64-entry replay window.
	for (int i = 0; i < 72; ++i) {
		RespCapture c;
		RequestOptions opts{};
		opts.user_ctx = &c;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
		                         &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}
	ASSERT_EQ(echo_b.calls, 72u);

	// Injecting the unseen but too-old frame must be rejected.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(old_frame.data(), old_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 72u);
}

TEST_F(NodeSecurity, ReplayWindowsIndependentPerSender) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	security::StaticKeyStore keys_c;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_c, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	BackendHolder bh_c(keys_c);

	licom::Node client_a(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	licom::Node client_c(tr_c, clk, st_c, rng, &bh_c.backend, &keys_c);

	ASSERT_EQ(client_a.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(client_c.init(make_sec_cfg(NodeId(3u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(client_a.advertise(60u), Status::Ok);
	ASSERT_EQ(client_c.advertise(60u), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client_a.poll(), Status::Ok);
	ASSERT_EQ(client_c.poll(), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	std::vector<std::uint8_t> frame_a;
	capture_next_frame(frame_a, false);
	RespCapture cap_a;
	RequestOptions opts{};
	opts.user_ctx = &cap_a;
	ASSERT_EQ(client_a.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                           &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client_a.poll(), Status::Ok);

	// Client C also sends its very first crypto_seq and must be accepted.
	RespCapture cap_c;
	RequestOptions opts_c{};
	opts_c.user_ctx = &cap_c;
	ASSERT_EQ(client_c.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                           &RespCapture::on_failure, opts_c),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client_c.poll(), Status::Ok);

	EXPECT_TRUE(cap_a.got_response);
	EXPECT_TRUE(cap_c.got_response);
	EXPECT_EQ(echo_b.calls, 2u);

	// Replaying Client A's frame still fails without affecting Client C.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(frame_a.data(), frame_a.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 2u);
}

TEST_F(NodeSecurity, ReplayPeerRestartKeepsNewEpochSlot) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	const NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                      SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	const NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                      SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 1u);

	// Restart client (new epoch via persisted SimStorage) and only refresh server->client.
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	std::vector<std::uint8_t> epoch2_frame;
	capture_next_frame(epoch2_frame, false);
	RespCapture c2;
	RequestOptions opts_2{};
	opts_2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts_2),
	          Status::Ok);
	clear_hook();

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(c2.got_response);
	EXPECT_EQ(echo_b.calls, 2u);

	// Replaying the very first frame of the new epoch must be rejected.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(epoch2_frame.data(), epoch2_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 2u);
}

TEST_F(NodeSecurity, ReplayOldEpochRejectedAfterRestart) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	REQUIRE_CONFIG(!LICOM_USE_VOLATILE_STORAGE);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	const NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                      SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	const NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                      SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> epoch1_frame;
	capture_next_frame(epoch1_frame, false);
	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 1u);

	// Restart client and advance server to epoch 2.
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	exchange_adv(client, server);
	RespCapture c2;
	RequestOptions opts_2{};
	opts_2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts_2),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 2u);

	// Injecting the old epoch-1 frame must be rejected.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(epoch1_frame.data(), epoch1_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 2u);
}

TEST_F(NodeSecurity, NonceIsAlways12BytesAcrossKeyedSuites) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY &&
	               LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY &&
	               LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD && LICOM_ENABLE_SUITE_AES128_GCM_AEAD);

	const std::array<std::pair<std::uint8_t, SecurityPolicy>, 4u> suites{ {
		{ kSuiteChaChaAuthOnly, SecurityPolicy::Integrity },
		{ kSuiteAes128Gmac, SecurityPolicy::Integrity },
		{ kSuiteChaChaAead, SecurityPolicy::Confidentiality },
		{ kSuiteAes128Gcm, SecurityPolicy::Confidentiality },
	} };

	for (const auto& [suite_raw, policy] : suites) {
		SimClock local_clk;
		SimRandom local_rng{ 900u };
		SimNetwork local_net{ &local_clk, &local_rng };
		SimStorage local_st_a;
		SimStorage local_st_b;
		EchoState local_echo{};
		std::array<state::EndpointEntry, 1u> local_ep{};

		auto& tr_a = local_net.add_node(SimNetwork::make_addr(1u));
		auto& tr_b = local_net.add_node(SimNetwork::make_addr(2u));

		security::StaticKeyStore keys_a;
		security::StaticKeyStore keys_b;
		set_static_key_for_suite(keys_a, 1u, suite_raw);
		set_static_key_for_suite(keys_b, 1u, suite_raw);
		BackendHolder bh_a(keys_a);
		BackendHolder bh_b(keys_b);
		SpyCryptoBackend spy_a(bh_a.backend);
		SpyCryptoBackend spy_b(bh_b.backend);

		licom::Node client(tr_a, local_clk, local_st_a, local_rng, &spy_a, &keys_a);
		licom::Node server(tr_b, local_clk, local_st_b, local_rng, &spy_b, &keys_b);

		const std::uint16_t mask = static_cast<std::uint16_t>(1u << suite_raw);
		ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), policy, make_suite(suite_raw), mask)),
		          Status::Ok);
		ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), policy, make_suite(suite_raw), mask)),
		          Status::Ok);
		bind_echo(server, local_ep, local_echo);
		exchange_adv(client, server);

		spy_a.reset_stats();
		spy_b.reset_stats();
		RespCapture cap;
		RequestOptions opts{};
		opts.user_ctx = &cap;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
		                         &RespCapture::on_response, &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);

		ASSERT_FALSE(spy_a.seal_records().empty());
		ASSERT_FALSE(spy_b.open_records().empty());
		EXPECT_EQ(spy_a.seal_records().front().nonce.size(), 12u);
		EXPECT_EQ(spy_b.open_records().front().nonce.size(), 12u);
	}
}

TEST_F(NodeSecurity, NonceUniqueAcrossConsecutiveFrames) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	constexpr std::size_t kCount = 20u;
	for (std::size_t i = 0u; i < kCount; ++i) {
		RespCapture c;
		RequestOptions opts{};
		opts.user_ctx = &c;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
		                         &RespCapture::on_response, &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	const auto seals = spy_a.seal_records();
	ASSERT_EQ(seals.size(), kCount);
	std::set<std::vector<std::uint8_t>> unique_nonces;
	for (const auto& rec : seals) {
		ASSERT_EQ(rec.nonce.size(), 12u);
		EXPECT_TRUE(unique_nonces.insert(rec.nonce).second);
	}
	EXPECT_EQ(unique_nonces.size(), kCount);
}

TEST_F(NodeSecurity, NonceUniqueAcrossSendersAtSameSequence) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	SimRandom rng_a{ 555u };
	SimRandom rng_c{ 555u };
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	security::StaticKeyStore keys_c;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_c, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	BackendHolder bh_c(keys_c);
	SpyCryptoBackend spy_a(bh_a.backend);
	SpyCryptoBackend spy_c(bh_c.backend);

	licom::Node client_a(tr_a, clk, st_a, rng_a, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	licom::Node client_c(tr_c, clk, st_c, rng_c, &spy_c, &keys_c);

	ASSERT_EQ(client_a.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(client_c.init(make_sec_cfg(NodeId(3u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client_a.poll(), Status::Ok);
	ASSERT_EQ(client_c.poll(), Status::Ok);

	spy_a.reset_stats();
	spy_c.reset_stats();
	RespCapture cap_a;
	RequestOptions opts_a{};
	opts_a.user_ctx = &cap_a;
	RespCapture cap_c;
	RequestOptions opts_c{};
	opts_c.user_ctx = &cap_c;
	ASSERT_EQ(client_a.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                           &RespCapture::on_failure, opts_a),
	          Status::Ok);
	ASSERT_EQ(client_c.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                           &RespCapture::on_failure, opts_c),
	          Status::Ok);

	ASSERT_FALSE(spy_a.seal_records().empty());
	ASSERT_FALSE(spy_c.seal_records().empty());
	EXPECT_NE(spy_a.seal_records().front().nonce, spy_c.seal_records().front().nonce);
}

TEST_F(NodeSecurity, NonceUniqueAcrossRestartEpochs) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	const NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                      SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	spy_a.reset_stats();

	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_FALSE(spy_a.seal_records().empty());
	const std::vector<std::uint8_t> nonce_epoch1 = spy_a.seal_records().front().nonce;

	// Re-init client with same persisted storage so restart epoch increments.
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	spy_a.reset_stats();

	RespCapture c2;
	RequestOptions opts_2{};
	opts_2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts_2),
	          Status::Ok);
	ASSERT_FALSE(spy_a.seal_records().empty());
	const std::vector<std::uint8_t> nonce_epoch2 = spy_a.seal_records().front().nonce;

	EXPECT_NE(nonce_epoch1, nonce_epoch2);
}

TEST_F(NodeSecurity, NonceAndAadMatchBetweenTxAndRx) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);
	SpyCryptoBackend spy_b(bh_b.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	spy_a.reset_stats();
	spy_b.reset_stats();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	ASSERT_EQ(spy_b.open_records().size(), 1u);

	const auto tx = spy_a.seal_records().front();
	const auto rx = spy_b.open_records().front();
	EXPECT_EQ(tx.suite.raw(), rx.suite.raw());
	EXPECT_EQ(tx.key_id, rx.key_id);
	EXPECT_EQ(tx.nonce, rx.nonce);
	EXPECT_EQ(tx.aad, rx.aad);
	EXPECT_FALSE(tx.aad.empty());
}

TEST_F(NodeSecurity, NonceChangesOnRetransmission) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteChaChaAead);
	set_static_key_for_suite(keys_b, 1u, kSuiteChaChaAead);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   make_suite(kSuiteChaChaAead), kMaskChaChaAead)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   make_suite(kSuiteChaChaAead), kMaskChaChaAead)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	std::vector<std::uint8_t> first_tx;
	capture_next_frame(first_tx, true);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	for (int step = 0; step < 200 && spy_a.seal_calls < 2u; ++step) {
		clk.advance_ms(50u);
		client.tick();
	}

	const auto seals = spy_a.seal_records();
	ASSERT_GE(seals.size(), 2u);
	EXPECT_NE(seals[0].nonce, seals[1].nonce);
	EXPECT_EQ(seals[0].nonce.size(), 12u);
	EXPECT_EQ(seals[1].nonce.size(), 12u);
}

TEST_F(NodeSecurity, AadNonEmptyAndChangesWithHeader) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	for (int i = 0; i < 2; ++i) {
		RespCapture c;
		RequestOptions opts{};
		opts.user_ctx = &c;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
		                         &RespCapture::on_response, &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	const auto seals = spy_a.seal_records();
	ASSERT_EQ(seals.size(), 2u);
	EXPECT_FALSE(seals[0].aad.empty());
	EXPECT_EQ(seals[0].aad.size(), seals[1].aad.size());
	EXPECT_NE(seals[0].aad, seals[1].aad);
}

TEST_F(NodeSecurity, AttackEveryByteFlipRejectedCrc32) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	run_every_byte_flip_attack(kSuiteCrc32Checksum, SecurityPolicy::Integrity);
}

TEST_F(NodeSecurity, AttackEveryByteFlipRejectedAes128Gcm) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	run_every_byte_flip_attack(kSuiteAes128Gcm, SecurityPolicy::Confidentiality);
}

TEST_F(NodeSecurity, AttackEveryByteFlipRejectedChaCha20Aead) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	run_every_byte_flip_attack(kSuiteChaChaAead, SecurityPolicy::Confidentiality);
}

TEST_F(NodeSecurity, AttackTagFlipReturnsSecurityNackCrc32) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node client(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	ASSERT_FALSE(captured.empty());
	captured.back() ^= 0xFFu;
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(captured.data(), captured.size()),
	                            Priority::default_value()),
	          Status::Ok);

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	EXPECT_FALSE(cap.got_response);
	EXPECT_TRUE(cap.got_failure);
	EXPECT_EQ(cap.fail_reason, NackReason::security());
}

TEST_F(NodeSecurity, AttackTagFlipReturnsSecurityNackAes128Gcm) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	ASSERT_FALSE(captured.empty());
	captured.back() ^= 0x5Au;
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(captured.data(), captured.size()),
	                            Priority::default_value()),
	          Status::Ok);

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	EXPECT_FALSE(cap.got_response);
	EXPECT_TRUE(cap.got_failure);
	EXPECT_EQ(cap.fail_reason, NackReason::security());
}

TEST_F(NodeSecurity, AttackPlaintextTamperRejectedAes128Gmac) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY);
	run_every_byte_flip_attack(kSuiteAes128Gmac, SecurityPolicy::Integrity);
}

TEST_F(NodeSecurity, AttackPlaintextTamperRejectedChaCha20AuthOnly) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY);
	run_every_byte_flip_attack(kSuiteChaChaAuthOnly, SecurityPolicy::Integrity);
}

TEST_F(NodeSecurity, AttackAllTruncationsRejectedAes128Gcm) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	for (std::size_t len = 1u; len < captured.size(); ++len) {
		ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(captured.data(), len),
		                            Priority::default_value()),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		tr_a.clear_rx();
		EXPECT_EQ(echo_b.calls, 0u) << "Truncated length " << len << " was accepted";
	}
}

TEST_F(NodeSecurity, AttackAppendedByteRejectedAes128Gcm) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	captured.push_back(0x00u);
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(captured.data(), captured.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
}

TEST_F(NodeSecurity, AttackPolicyDowngradeUnprotectedIntegrity) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node server(tr_b, clk, st_b, rng);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	send_unprotected_request(tr_a, NodeId(1u), NodeId(2u), 2u, SequenceNumber(1u),
	                         RestartEpoch(1u));
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	expect_security_nack(tr_a, true);
}

TEST_F(NodeSecurity, AttackPolicyDowngradeUnprotectedConfidentiality) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	send_unprotected_request(tr_a, NodeId(1u), NodeId(2u), 2u, SequenceNumber(1u),
	                         RestartEpoch(1u));

	std::vector<std::uint8_t> wire;
	capture_next_frame(wire, false);
	ASSERT_EQ(server.poll(), Status::Ok);
	clear_hook();
	EXPECT_EQ(echo_b.calls, 0u);

	ASSERT_FALSE(wire.empty());
	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(wire.data(), wire.size()), view), Status::Ok);
	EXPECT_TRUE(view.has_security);

	spy_a.reset_stats();
	ASSERT_EQ(client.poll(), Status::Ok);
	const auto opens = spy_a.open_records();
	ASSERT_EQ(opens.size(), 1u);
	ASSERT_EQ(opens.front().result, Status::Ok);

	SectionIterator it(Bytes(opens.front().payload.data(), opens.front().payload.size()));
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_EQ(sec.type, SectionType::Ack);
	EXPECT_TRUE(sec.data.ack.nack);
	EXPECT_EQ(sec.data.ack.reason, NackReason::security());
}

TEST_F(NodeSecurity, AttackPolicyDowngradeAuthOnlyWhenConfidentialityRequired) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_b(keys_b);

	licom::Node rogue(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	// Rogue pretends to only speak CRC-32; server strictly requires Confidentiality.
	ASSERT_EQ(rogue.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                  SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	exchange_adv(rogue, server);

	std::vector<std::uint8_t> crc_frame;
	capture_next_frame(crc_frame, false);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	// Even if rogue crafts a CRC-32 frame directly, server must reject it.
	if (rogue.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                  &RespCapture::on_response, &RespCapture::on_failure, opts) == Status::Ok) {
		clear_hook();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(rogue.poll(), Status::Ok);
		EXPECT_EQ(echo_b.calls, 0u);
		EXPECT_FALSE(cap.got_response);
	}
	else {
		clear_hook();
		EXPECT_EQ(echo_b.calls, 0u);
	}
}

TEST_F(NodeSecurity, AttackWrongKeySameKeyIdRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	ASSERT_EQ(keys_a.add_key(1u, as_bytes(kAes128Key)), Status::Ok);
	ASSERT_EQ(keys_b.add_key(1u, as_bytes(kAes128Key)), Status::Ok);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	ASSERT_EQ(keys_a.remove_key(1u), Status::Ok);
	ASSERT_EQ(keys_a.add_key(1u, as_bytes(kAltAes128Key)), Status::Ok);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	EXPECT_FALSE(cap.got_response);
}

TEST_F(NodeSecurity, AttackUnknownKeyIdRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	add_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	add_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	ASSERT_EQ(keys_a.remove_key(1u), Status::Ok);
	set_static_key_for_suite(keys_a, 9u, kSuiteAes128Gcm);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	EXPECT_FALSE(cap.got_response);
}

TEST_F(NodeSecurity, AttackCrossDestinationReplayRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	security::StaticKeyStore keys_c;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_c, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	BackendHolder bh_c(keys_c);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server_b(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	licom::Node server_c(tr_c, clk, st_c, rng, &bh_c.backend, &keys_c);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server_b.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server_c.init(make_sec_cfg(NodeId(3u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server_b, ep_b, echo_b);
	bind_echo(server_c, ep_c, echo_c);

	ASSERT_EQ(client.advertise(60u), Status::Ok);
	ASSERT_EQ(server_b.advertise(60u), Status::Ok);
	ASSERT_EQ(server_c.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(server_b.poll(), Status::Ok);
	ASSERT_EQ(server_c.poll(), Status::Ok);

	std::vector<std::uint8_t> captured;
	capture_next_frame(captured, false);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server_b.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 1u);

	// Redirect exact captured frame to server_c sharing the same PSK.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(3u), Bytes(captured.data(), captured.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server_c.poll(), Status::Ok);
	EXPECT_EQ(echo_c.calls, 0u);
}

TEST_F(NodeSecurity, AttackMidSessionKeyMutationRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	add_key_for_suite(keys_a, 1u, kSuiteChaChaAead);
	add_key_for_suite(keys_b, 1u, kSuiteChaChaAead);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   make_suite(kSuiteChaChaAead), kMaskChaChaAead)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   make_suite(kSuiteChaChaAead), kMaskChaChaAead)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 1u);

	// Replace key_id=1 on server with different key material.
	ASSERT_EQ(keys_b.remove_key(1u), Status::Ok);
	ASSERT_EQ(keys_b.add_key(1u, as_bytes(kAltChaCha256Key)), Status::Ok);

	RespCapture c2;
	RequestOptions opts_2{};
	opts_2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_2),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 1u);
	EXPECT_FALSE(c2.got_response);
}

TEST_F(NodeSecurity, EdgeZeroLengthPayloadAllSuites) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32 && LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY &&
	               LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY &&
	               LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD && LICOM_ENABLE_SUITE_AES128_GCM_AEAD);

	const std::array<std::pair<std::uint8_t, SecurityPolicy>, 5u> suites{ {
		{ kSuiteCrc32Checksum, SecurityPolicy::Integrity },
		{ kSuiteChaChaAuthOnly, SecurityPolicy::Integrity },
		{ kSuiteAes128Gmac, SecurityPolicy::Integrity },
		{ kSuiteChaChaAead, SecurityPolicy::Confidentiality },
		{ kSuiteAes128Gcm, SecurityPolicy::Confidentiality },
	} };

	for (const auto& [suite_raw, policy] : suites) {
		SimClock local_clk;
		SimRandom local_rng{ 910u };
		SimNetwork local_net{ &local_clk, &local_rng };
		SimStorage local_st_a;
		SimStorage local_st_b;
		EchoState local_echo{};
		std::array<state::EndpointEntry, 1u> local_ep{};

		auto& tr_a = local_net.add_node(SimNetwork::make_addr(1u));
		auto& tr_b = local_net.add_node(SimNetwork::make_addr(2u));

		security::StaticKeyStore keys_a;
		security::StaticKeyStore keys_b;
		set_static_key_for_suite(keys_a, 1u, suite_raw);
		set_static_key_for_suite(keys_b, 1u, suite_raw);
		BackendHolder bh_a(keys_a);
		BackendHolder bh_b(keys_b);

		licom::Node client(tr_a, local_clk, local_st_a, local_rng,
		                   suite_raw == kSuiteCrc32Checksum ? nullptr : &bh_a.backend,
		                   suite_raw == kSuiteCrc32Checksum ? nullptr : &keys_a);
		licom::Node server(tr_b, local_clk, local_st_b, local_rng,
		                   suite_raw == kSuiteCrc32Checksum ? nullptr : &bh_b.backend,
		                   suite_raw == kSuiteCrc32Checksum ? nullptr : &keys_b);

		const std::uint16_t mask = static_cast<std::uint16_t>(1u << suite_raw);
		ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), policy, make_suite(suite_raw), mask)),
		          Status::Ok);
		ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), policy, make_suite(suite_raw), mask)),
		          Status::Ok);
		bind_echo(server, local_ep, local_echo);
		exchange_adv(client, server);

		RespCapture cap;
		RequestOptions opts{};
		opts.user_ctx = &cap;
		ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
		                         &RespCapture::on_failure, opts),
		          Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);

		EXPECT_TRUE(cap.got_response) << "suite=" << static_cast<int>(suite_raw);
		EXPECT_EQ(cap.status, ResponseStatus::ok());
		EXPECT_TRUE(cap.payload.empty());
		EXPECT_EQ(local_echo.calls, 1u);
	}
}

TEST_F(NodeSecurity, EdgeLargePayloadNearMtuAndOversized) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	constexpr std::size_t kSafeLarge = (LICOM_MAX_MESSAGE > 80u) ? (LICOM_MAX_MESSAGE - 80u) : 16u;
	std::vector<std::uint8_t> large(kSafeLarge);
	for (std::size_t i = 0u; i < large.size(); ++i) {
		large[i] = static_cast<std::uint8_t>(i & 0xFFu);
	}

	RespCapture cap_ok;
	RequestOptions opts_ok{};
	opts_ok.user_ctx = &cap_ok;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes(large.data(), large.size()),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_ok),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(cap_ok.got_response);
	EXPECT_EQ(cap_ok.payload, large);

	// Oversized payload cannot fit with header + section + security overhead.
	std::vector<std::uint8_t> too_big(LICOM_MAX_MESSAGE + 1u, 0xABu);
	RespCapture cap_big;
	RequestOptions opts_big{};
	opts_big.user_ctx = &cap_big;
	EXPECT_NE(client.request(NodeId(2u), EndpointId(1u), Bytes(too_big.data(), too_big.size()),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_big),
	          Status::Ok);
}

TEST_F(NodeSecurity, EdgeRetransmitSealFailureFailsFast) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	spy_a.reset_stats();
	spy_a.fail_on_seal_call = 2u; // let initial send succeed, fail first retry re-seal

	std::vector<std::uint8_t> dropped;
	capture_next_frame(dropped, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();

	for (int step = 0; step < 200 && !cap.got_failure; ++step) {
		clk.advance_ms(50u);
		client.tick();
	}

	EXPECT_FALSE(cap.got_response);
	EXPECT_TRUE(cap.got_failure);
	EXPECT_EQ(cap.fail_reason, NackReason::security());
	EXPECT_EQ(spy_a.seal_calls, 2u);
	EXPECT_EQ(spy_a.seal_failures, 1u);
	EXPECT_EQ(client.state().requests.size(), 0u);
}

TEST_F(NodeSecurity, EdgeMissingCryptoBackendFailsTx) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng); // no crypto backend
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_a.prefer_securing_broadcast = false;
	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_b.prefer_securing_broadcast = false;

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	tr_b.clear_rx();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	EXPECT_NE(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	EXPECT_EQ(tr_b.pending_rx(), 0u);
}

TEST_F(NodeSecurity, EdgeMissingKeyFailsTx) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore empty_keys;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(empty_keys);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &empty_keys);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_a.prefer_securing_broadcast = false;
	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_b.prefer_securing_broadcast = false;

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	tr_b.clear_rx();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	EXPECT_NE(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	EXPECT_EQ(tr_b.pending_rx(), 0u);
}

TEST_F(NodeSecurity, EdgeBackendReportsUnsupportedSuiteFailsTx) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	exchange_adv(client, server);
	tr_b.clear_rx();

	spy_a.force_unsupported = true;
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	EXPECT_NE(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	EXPECT_EQ(tr_b.pending_rx(), 0u);
}

TEST_F(NodeSecurity, EdgeNoCommonSuiteFailsTxWithoutDowngrade) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(2u, kChaCha256Key));
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_a.prefer_securing_broadcast = false;
	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                make_suite(kSuiteChaChaAead), kMaskChaChaAead);
	cfg_b.prefer_securing_broadcast = false;

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	tr_b.clear_rx();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	EXPECT_NE(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	EXPECT_EQ(tr_b.pending_rx(), 0u);
}

TEST_F(NodeSecurity, EdgeSuiteSelectionPrefersPeerSprefAes) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	const std::uint16_t mask = static_cast<std::uint16_t>(kMaskAesGmac | kMaskAesGcm);
	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                   make_suite(kSuiteAes128Gmac), mask)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   make_suite(kSuiteAes128Gcm), mask)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(cap.got_response);
	ASSERT_FALSE(spy_a.seal_records().empty());
	EXPECT_EQ(spy_a.seal_records().front().suite.raw(), kSuiteAes128Gcm);
}

TEST_F(NodeSecurity, EdgeSuiteSelectionPrefersPeerSprefChaCha) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY &&
	               LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteChaChaAead);
	set_static_key_for_suite(keys_b, 1u, kSuiteChaChaAead);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	const std::uint16_t mask = static_cast<std::uint16_t>(kMaskChaChaAuth | kMaskChaChaAead);
	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                   make_suite(kSuiteChaChaAuthOnly), mask)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   make_suite(kSuiteChaChaAead), mask)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);
	spy_a.reset_stats();

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(cap.got_response);
	ASSERT_FALSE(spy_a.seal_records().empty());
	EXPECT_EQ(spy_a.seal_records().front().suite.raw(), kSuiteChaChaAead);
}

TEST_F(NodeSecurity, EdgePeerScopedKeyPreferredOverSharedKey) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	security::StaticKeyStore keys_c;

	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_PEER_KEY(2u, 2u, kAltAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(2u, kAltAes128Key));
	LICOM_DEFINE_KEYS(keys_c, LICOM_DEFINE_KEY(1u, kAes128Key));

	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	BackendHolder bh_c(keys_c);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server_b(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	licom::Node server_c(tr_c, clk, st_c, rng, &bh_c.backend, &keys_c);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server_b.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server_c.init(make_sec_cfg(NodeId(3u), SecurityPolicy::Confidentiality,
	                                     SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server_b, ep_b, echo_b);
	bind_echo(server_c, ep_c, echo_c);

	ASSERT_EQ(client.advertise(60u), Status::Ok);
	ASSERT_EQ(server_b.advertise(60u), Status::Ok);
	ASSERT_EQ(server_c.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(server_b.poll(), Status::Ok);
	ASSERT_EQ(server_c.poll(), Status::Ok);

	spy_a.reset_stats();
	RespCapture cap_b;
	RequestOptions opts{};
	opts.user_ctx = &cap_b;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	EXPECT_EQ(spy_a.seal_records().front().key_id, 2u);
	ASSERT_EQ(server_b.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(cap_b.got_response);

	spy_a.reset_stats();
	RespCapture cap_c;
	RequestOptions opts_c{};
	opts_c.user_ctx = &cap_c;
	ASSERT_EQ(client.request(NodeId(3u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_c),
	          Status::Ok);
	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	EXPECT_EQ(spy_a.seal_records().front().key_id, 1u);
	ASSERT_EQ(server_c.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(cap_c.got_response);
	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	EXPECT_EQ(spy_a.seal_records().front().key_id, 1u);
}

TEST_F(NodeSecurity, EdgeBroadcastSecuringConfig) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	(void) net.add_node(SimNetwork::make_addr(2u));

	licom::Node node(tr_a, clk, st_a, rng);
	NodeConfig cfg = make_sec_cfg(NodeId(1u), SecurityPolicy::None,
	                              SecuritySuite::crc32_integrity(), kMaskCrc32);
	cfg.prefer_securing_broadcast = false;
	ASSERT_EQ(node.init(cfg), Status::Ok);

	std::vector<std::uint8_t> bcast_plain;
	capture_next_frame(bcast_plain, false);
	ASSERT_EQ(node.advertise(60u), Status::Ok);
	clear_hook();

	MessageView view_plain{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(bcast_plain.data(), bcast_plain.size()),
	                                            view_plain),
	          Status::Ok);
	EXPECT_FALSE(view_plain.has_security);

	cfg.prefer_securing_broadcast = true;
	ASSERT_EQ(node.init(cfg), Status::Ok);

	std::vector<std::uint8_t> bcast_sec;
	capture_next_frame(bcast_sec, false);
	ASSERT_EQ(node.advertise(60u), Status::Ok);
	clear_hook();

	MessageView view_sec{};
	ASSERT_EQ(
		MessageView::parse_with_suite_tag(Bytes(bcast_sec.data(), bcast_sec.size()), view_sec),
		Status::Ok);
	EXPECT_TRUE(view_sec.has_security);
}

TEST_F(NodeSecurity, EdgeUnicastSecuringConfig) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node client(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::None,
	                                SecuritySuite::crc32_integrity(), kMaskCrc32);
	cfg_a.prefer_securing_unicast = false;
	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::None,
	                                SecuritySuite::crc32_integrity(), kMaskCrc32);
	cfg_b.prefer_securing_unicast = false;

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> wire_plain;
	capture_next_frame(wire_plain, false);
	RespCapture c1;
	RequestOptions opts{};
	opts.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	MessageView view_plain{};
	ASSERT_EQ(
		MessageView::parse_with_suite_tag(Bytes(wire_plain.data(), wire_plain.size()), view_plain),
		Status::Ok);
	EXPECT_FALSE(view_plain.has_security);

	cfg_a.prefer_securing_unicast = true;
	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	exchange_adv(client, server);

	std::vector<std::uint8_t> wire_sec;
	capture_next_frame(wire_sec, false);
	RespCapture c2;
	RequestOptions opts_2{};
	opts_2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes{}, &RespCapture::on_response,
	                         &RespCapture::on_failure, opts_2),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	MessageView view_sec{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(wire_sec.data(), wire_sec.size()), view_sec),
	          Status::Ok);
	EXPECT_TRUE(view_sec.has_security);
}

TEST_F(NodeSecurity, EdgeResponseIsAlsoProtected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_b(bh_b.backend);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);

	spy_b.reset_stats();
	std::vector<std::uint8_t> resp_wire;
	capture_next_frame(resp_wire, false);
	ASSERT_EQ(server.poll(), Status::Ok);
	clear_hook();
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(cap.got_response);
	EXPECT_GE(spy_b.seal_calls, 1u);
	ASSERT_FALSE(resp_wire.empty());
	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(resp_wire.data(), resp_wire.size()), view),
	          Status::Ok);
	EXPECT_TRUE(view.has_security);
	if constexpr (kUsingMbedTls) {
		EXPECT_FALSE(contains_subseq(resp_wire, as_bytes(kSecretMarker)));
	}
}

TEST_F(NodeSecurity, EdgeBidirectionalConcurrentRequests) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node node_a(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node node_b(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(node_a.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(node_b.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(node_a, ep_a, echo_a);
	bind_echo(node_b, ep_b, echo_b);
	exchange_adv(node_a, node_b);

	const std::array<std::uint8_t, 3u> msg_ab{ 0xAAu, 0x01u, 0x02u };
	const std::array<std::uint8_t, 3u> msg_ba{ 0xBBu, 0x03u, 0x04u };
	RespCapture cap_a;
	RequestOptions opts_a{};
	opts_a.user_ctx = &cap_a;
	RespCapture cap_b;
	RequestOptions opts_b{};
	opts_b.user_ctx = &cap_b;

	ASSERT_EQ(node_a.request(NodeId(2u), EndpointId(1u), as_bytes(msg_ab),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_a),
	          Status::Ok);
	ASSERT_EQ(node_b.request(NodeId(1u), EndpointId(1u), as_bytes(msg_ba),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_b),
	          Status::Ok);

	ASSERT_EQ(node_a.poll(), Status::Ok);
	ASSERT_EQ(node_b.poll(), Status::Ok);
	ASSERT_EQ(node_a.poll(), Status::Ok);
	ASSERT_EQ(node_b.poll(), Status::Ok);

	EXPECT_TRUE(cap_a.got_response);
	EXPECT_TRUE(cap_b.got_response);
	EXPECT_EQ(echo_a.calls, 1u);
	EXPECT_EQ(echo_b.calls, 1u);
	EXPECT_TRUE(std::equal(cap_a.payload.begin(), cap_a.payload.end(), msg_ab.begin()));
	EXPECT_TRUE(std::equal(cap_b.payload.begin(), cap_b.payload.end(), msg_ba.begin()));
}

TEST_F(NodeSecurity, EdgeMixedSuiteClientsOnOneServer) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD && LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	auto& tr_c = net.add_node(SimNetwork::make_addr(3u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	security::StaticKeyStore keys_c;

	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kChaCha256Key));
	LICOM_DEFINE_KEYS(keys_c, LICOM_DEFINE_KEY(2u, kAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_PEER_KEY(1u, 1u, kChaCha256Key),
	                  LICOM_DEFINE_PEER_KEY(2u, 3u, kAes128Key));

	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	BackendHolder bh_c(keys_c);
	SpyCryptoBackend spy_b(bh_b.backend);

	licom::Node client_chacha(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);
	licom::Node client_aes(tr_c, clk, st_c, rng, &bh_c.backend, &keys_c);

	const std::uint16_t both_mask = static_cast<std::uint16_t>(kMaskChaChaAead | kMaskAesGcm);
	NodeConfig server_cfg =
		make_sec_cfg(NodeId(2u), SecurityPolicy::None, SecuritySuite::aes128_gcm_aead(), both_mask);
	server_cfg.prefer_securing_broadcast = false;

	ASSERT_EQ(client_chacha.init(make_sec_cfg(NodeId(1u), SecurityPolicy::None,
	                                          make_suite(kSuiteChaChaAead), kMaskChaChaAead)),
	          Status::Ok);
	ASSERT_EQ(server.init(server_cfg), Status::Ok);
	ASSERT_EQ(client_aes.init(make_sec_cfg(NodeId(3u), SecurityPolicy::None,
	                                       SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(client_chacha.advertise(60u), Status::Ok);
	ASSERT_EQ(client_aes.advertise(60u), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client_chacha.poll(), Status::Ok);
	ASSERT_EQ(client_aes.poll(), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	spy_b.reset_stats();
	RespCapture cap_a;
	RequestOptions opts_a{};
	opts_a.user_ctx = &cap_a;
	RespCapture cap_c;
	RequestOptions opts_c{};
	opts_c.user_ctx = &cap_c;
	ASSERT_EQ(client_chacha.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                                &RespCapture::on_response, &RespCapture::on_failure, opts_a),
	          Status::Ok);
	ASSERT_EQ(client_aes.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                             &RespCapture::on_response, &RespCapture::on_failure, opts_c),
	          Status::Ok);

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client_chacha.poll(), Status::Ok);
	ASSERT_EQ(client_aes.poll(), Status::Ok);

	EXPECT_TRUE(cap_a.got_response);
	EXPECT_TRUE(cap_c.got_response);
	EXPECT_EQ(echo_b.calls, 2u);
	ASSERT_EQ(spy_b.open_records().size(), 2u);
	EXPECT_EQ(spy_b.open_records()[0].suite.raw(), kSuiteChaChaAead);
	EXPECT_EQ(spy_b.open_records()[1].suite.raw(), kSuiteAes128Gcm);
}

TEST_F(NodeSecurity, EdgeKeyStoreCrudCapacityAndValidation) {
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	security::StaticKeyStore store;
	EXPECT_EQ(store.count(), 0u);

	// Empty and oversized keys rejected.
	EXPECT_EQ(store.add_key(1u, Bytes{}), Status::BadValue);
	std::array<std::uint8_t, config::kMaxSecurityKeyLength + 1u> oversized{};
	EXPECT_EQ(store.add_key(1u, as_bytes(oversized)), Status::BadValue);

	// Insert, duplicate reject, lookup, buffer-full.
	ASSERT_EQ(store.add_key(1u, as_bytes(kAes128Key)), Status::Ok);
	EXPECT_EQ(store.count(), 1u);
	EXPECT_EQ(store.add_key(1u, as_bytes(kAes128Key)), Status::AlreadyExists);

	std::array<std::uint8_t, 8u> small_buf{};
	std::size_t out_len = 0u;
	EXPECT_EQ(store.find_key(1u, helpers::Span<std::uint8_t>(small_buf.data(), small_buf.size()),
	                         out_len),
	          Status::BufferFull);

	std::array<std::uint8_t, 32u> full_buf{};
	interfaces::KeyMetadata meta_out{};
	ASSERT_EQ(store.find_key(1u, helpers::Span<std::uint8_t>(full_buf.data(), full_buf.size()),
	                         out_len, &meta_out),
	          Status::Ok);
	EXPECT_EQ(out_len, kAes128Key.size());
	EXPECT_EQ(std::memcmp(full_buf.data(), kAes128Key.data(), kAes128Key.size()), 0);

	// Remove returns NotFound afterwards.
	ASSERT_EQ(store.remove_key(1u), Status::Ok);
	EXPECT_EQ(store.count(), 0u);
	EXPECT_EQ(store.remove_key(1u), Status::NotFound);
	EXPECT_EQ(
		store.find_key(1u, helpers::Span<std::uint8_t>(full_buf.data(), full_buf.size()), out_len),
		Status::NotFound);

	// Fill to kCapacity and confirm NoResources on overflow.
	for (std::size_t i = 0u; i < security::StaticKeyStore::kDynamicCapacity; ++i) {
		ASSERT_EQ(store.add_key(static_cast<std::uint8_t>(i), as_bytes(kAes128Key)), Status::Ok);
	}
	EXPECT_EQ(store.count(), security::StaticKeyStore::kDynamicCapacity);
	EXPECT_EQ(store.add_key(200u, as_bytes(kAes128Key)), Status::NoResources);

	store.clear();
	EXPECT_EQ(store.count(), 0u);
}

TEST_F(NodeSecurity, AttackPolicyDowngradeRealAuthOnlyWhenConfidentialityRequired) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY);
	const SecuritySuite gcm = SecuritySuite::aes128_gcm_aead();
	const SecuritySuite gmac = SecuritySuite::aes128_gmac_auth_only();
	const auto mask_gcm = static_cast<std::uint16_t>(1u << gcm.raw());
	const auto mask_gmac = static_cast<std::uint16_t>(1u << gmac.raw());
	const auto mask_both = static_cast<std::uint16_t>(mask_gcm | mask_gmac);

	// Mint a genuine AES-128-GMAC Auth-Only REQUEST on an isolated net.
	SimClock local_clk;
	SimRandom local_rng{ 921u };
	SimNetwork local_net{ &local_clk, &local_rng };
	SimStorage local_st_a;
	SimStorage local_st_b;
	auto& local_tr_a = local_net.add_node(SimNetwork::make_addr(1u));
	auto& local_tr_b = local_net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore local_keys_a;
	security::StaticKeyStore local_keys_b;
	LICOM_DEFINE_KEYS(local_keys_a, LICOM_DEFINE_KEY(1u, kAes128Key));
	LICOM_DEFINE_KEYS(local_keys_b, LICOM_DEFINE_KEY(1u, kAes128Key));
	BackendHolder local_bh_a(local_keys_a);
	BackendHolder local_bh_b(local_keys_b);

	licom::Node auth_client(local_tr_a, local_clk, local_st_a, local_rng, &local_bh_a.backend,
	                        &local_keys_a);
	licom::Node auth_server(local_tr_b, local_clk, local_st_b, local_rng, &local_bh_b.backend,
	                        &local_keys_b);
	ASSERT_EQ(
		auth_client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Authenticity, gmac, mask_gmac)),
		Status::Ok);
	ASSERT_EQ(
		auth_server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Authenticity, gmac, mask_gmac)),
		Status::Ok);
	exchange_adv(auth_client, auth_server);

	std::vector<std::uint8_t> auth_frame;
	local_net.set_drop_predicate([&auth_frame](const SimPacket& pkt) {
		if (auth_frame.empty()) {
			auth_frame = pkt.data;
		}
		return true;
	});
	RespCapture auth_cap;
	RequestOptions auth_opts{};
	auth_opts.user_ctx = &auth_cap;
	ASSERT_EQ(auth_client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                              &RespCapture::on_response, &RespCapture::on_failure, auth_opts),
	          Status::Ok);
	local_net.set_drop_predicate(nullptr);
	ASSERT_FALSE(auth_frame.empty());

	// Server supports GMAC in suite_mask and holds the key, so rejection must come from sreq.
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(1u, kAes128Key));
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);
	SpyCryptoBackend spy_b(bh_b.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);
	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality, gcm, mask_gcm)),
	          Status::Ok);
	ASSERT_EQ(
		server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality, gcm, mask_both)),
		Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	spy_b.reset_stats();
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(auth_frame.data(), auth_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);

	std::vector<std::uint8_t> wire;
	capture_next_frame(wire, false);
	ASSERT_EQ(server.poll(), Status::Ok);
	clear_hook();

	EXPECT_EQ(echo_b.calls, 0u);
	EXPECT_EQ(spy_b.open_calls, 0u);
	ASSERT_FALSE(wire.empty());
	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(wire.data(), wire.size()), view), Status::Ok);
	EXPECT_TRUE(view.has_security);

	spy_a.reset_stats();
	ASSERT_EQ(client.poll(), Status::Ok);
	const auto opens = spy_a.open_records();
	ASSERT_EQ(opens.size(), 1u);
	ASSERT_EQ(opens.front().result, Status::Ok);

	SectionIterator it(Bytes(opens.front().payload.data(), opens.front().payload.size()));
	ParsedSection sec{};
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_EQ(sec.type, SectionType::Ack);
	EXPECT_TRUE(sec.data.ack.nack);
	EXPECT_EQ(sec.data.ack.reason, NackReason::security());
}

TEST_F(NodeSecurity, AttackPolicyDowngradeCrc32AndUnprotectedWhenAuthenticityRequired) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY && LICOM_ENABLE_SUITE_CRC32);
	const SecuritySuite gmac = SecuritySuite::aes128_gmac_auth_only();
	const auto mask_gmac = static_cast<std::uint16_t>(1u << gmac.raw());
	const auto mask_both = static_cast<std::uint16_t>(mask_gmac | kMaskCrc32);

	// Mint a genuine CRC-32 REQUEST on an isolated net.
	SimClock local_clk;
	SimRandom local_rng{ 922u };
	SimNetwork local_net{ &local_clk, &local_rng };
	SimStorage local_st_a;
	SimStorage local_st_b;
	auto& local_tr_a = local_net.add_node(SimNetwork::make_addr(1u));
	auto& local_tr_b = local_net.add_node(SimNetwork::make_addr(2u));
	licom::Node crc_client(local_tr_a, local_clk, local_st_a, local_rng);
	licom::Node crc_server(local_tr_b, local_clk, local_st_b, local_rng);
	ASSERT_EQ(crc_client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                       SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(crc_server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                       SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	exchange_adv(crc_client, crc_server);

	std::vector<std::uint8_t> crc_frame;
	local_net.set_drop_predicate([&crc_frame](const SimPacket& pkt) {
		if (crc_frame.empty()) {
			crc_frame = pkt.data;
		}
		return true;
	});
	RespCapture crc_cap;
	RequestOptions crc_opts{};
	crc_opts.user_ctx = &crc_cap;
	ASSERT_EQ(crc_client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                             &RespCapture::on_response, &RespCapture::on_failure, crc_opts),
	          Status::Ok);
	local_net.set_drop_predicate(nullptr);
	ASSERT_FALSE(crc_frame.empty());

	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));
	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(1u, kAes128Key));
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Authenticity, gmac, mask_gmac)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Authenticity, gmac, mask_both)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	// Auth-Only keeps NACK sections plaintext, so expect_security_nack parses directly.
	send_unprotected_request(tr_a, NodeId(1u), NodeId(2u), 2u, SequenceNumber(10u),
	                         RestartEpoch(1u));
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	expect_security_nack(tr_a, true);

	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(crc_frame.data(), crc_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
	expect_security_nack(tr_a, true);
}

TEST_F(NodeSecurity, EdgeAsymmetricSreqUpgradesTxToPeerRequirement) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, SecuritySuite::aes128_gcm_aead().raw());
	set_static_key_for_suite(keys_b, 1u, SecuritySuite::aes128_gcm_aead().raw());
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);
	SpyCryptoBackend spy_b(bh_b.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &spy_b, &keys_b);

	licom::NodeConfig client_cfg =
		make_sec_cfg(NodeId(1u), SecurityPolicy::None, SecuritySuite::null(), kMaskAesGcm);
	client_cfg.prefer_securing_unicast = false;
	client_cfg.prefer_securing_broadcast = false;

	ASSERT_EQ(client.init(client_cfg), Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	ASSERT_EQ(client.advertise(60u), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok); // Learns server requires Confidentiality.
	ASSERT_EQ(server.poll(), Status::Ok); // Drops client's unprotected ADV.

	spy_a.reset_stats();
	spy_b.reset_stats();
	const std::array<std::uint8_t, 2u> tiny = { 0xABu,
		                                        0xCDu }; // Fits within 64 B unknown-peer cap.
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), Bytes(tiny.data(), tiny.size()),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	EXPECT_EQ(spy_a.seal_records().front().suite, SecuritySuite::aes128_gcm_aead());

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(cap.got_response);
	EXPECT_EQ(echo_b.calls, 1u);
	EXPECT_EQ(spy_b.open_records().size(), 1u);
}

TEST_F(NodeSecurity, ReplayWindowUnchangedAfterFailedAuth) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::vector<std::uint8_t> valid_frame;
	capture_next_frame(valid_frame, true);
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	clear_hook();
	ASSERT_FALSE(valid_frame.empty());

	// Inject a forged copy with the exact same crypto_seq (bad tag).
	std::vector<std::uint8_t> forged = valid_frame;
	forged.back() ^= 0xFFu;
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(forged.data(), forged.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	tr_a.clear_rx(); // discard NACK(SECURITY)
	EXPECT_EQ(echo_b.calls, 0u);

	// The authentic frame with that exact same crypto_seq must still be accepted.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u),
	                            Bytes(valid_frame.data(), valid_frame.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 1u);
	EXPECT_TRUE(cap.got_response);
}

TEST_F(NodeSecurity, ReplayWindowsIndependentPerKeyId) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_KEY(2u, kAltAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_KEY(2u, kAltAes128Key));
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	RequestOptions opts_k1{};
	opts_k1.key_id = 1u;
	RequestOptions opts_k2{};
	opts_k2.key_id = 2u;

	std::vector<std::uint8_t> frame_k1;
	capture_next_frame(frame_k1, false);
	RespCapture c1;
	opts_k1.user_ctx = &c1;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_k1),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	ASSERT_EQ(echo_b.calls, 1u);

	// Request with key_id=2 must succeed independently of key_id=1's window.
	std::vector<std::uint8_t> frame_k2;
	capture_next_frame(frame_k2, false);
	RespCapture c2;
	opts_k2.user_ctx = &c2;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_k2),
	          Status::Ok);
	clear_hook();
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(c2.got_response);
	EXPECT_EQ(echo_b.calls, 2u);

	// Replaying either frame must be rejected.
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(frame_k1.data(), frame_k1.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(frame_k2.data(), frame_k2.size()),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 2u);
}

TEST_F(NodeSecurity, InitialCryptoSeqHasMsbCleared) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_a, 1u, kSuiteAes128Gcm);
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);

	EXPECT_EQ(client.state().next_crypto_seq.raw() & 0x80000000u, 0u);
}

TEST_F(NodeSecurity, AttackKeyPermissionViolationRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;

	static constexpr interfaces::KeyMetadata kTxOnly = []() constexpr {
		interfaces::KeyMetadata m{};
		m.allow_tx = true;
		m.allow_rx = false;
		return m;
	}();
	static constexpr interfaces::KeyMetadata kRxOnly = []() constexpr {
		interfaces::KeyMetadata m{};
		m.allow_tx = false;
		m.allow_rx = true;
		return m;
	}();

	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(3u, kAes128Key),
	                  LICOM_DEFINE_KEY(1u, kAes128Key, kTxOnly),
	                  LICOM_DEFINE_KEY(2u, kAltAes128Key, kRxOnly));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(3u, kAes128Key),
	                  LICOM_DEFINE_KEY(1u, kAes128Key, kTxOnly));

	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	// TX with rx-only key_id=2 must fail locally.
	RequestOptions opts_rx_only{};
	opts_rx_only.key_id = 2u;
	RespCapture cap_tx;
	opts_rx_only.user_ctx = &cap_tx;
	EXPECT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_rx_only),
	          Status::Security);

	// TX with key_id=1 succeeds on A, but B must reject it because allow_rx=false.
	RequestOptions opts_tx_only{};
	opts_tx_only.key_id = 1u;
	RespCapture cap_rx;
	opts_tx_only.user_ctx = &cap_rx;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_tx_only),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
}

TEST_F(NodeSecurity, AttackBroadcastSecurityFailureIsSilentNoNack) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_CRC32);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node client(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::None, SecuritySuite::null(),
	                                   kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);

	// Send unprotected broadcast (policy downgrade).
	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId::broadcast();
	hdr.sender = NodeId(1u);
	hdr.sequence = SequenceNumber(1u);
	hdr.epoch = RestartEpoch(1u);
	hdr.ack_requested = false;
	PublishSection pub{};
	pub.topic_id = TopicId(10u);
	pub.payload = as_bytes(kSecretMarker);
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	ASSERT_EQ(mb.write_section(pub), Status::Ok);
	ASSERT_EQ(tr_a.send_broadcast(mb.written(), Priority::default_value()), Status::Ok);

	tr_a.clear_rx();
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(tr_a.pending_rx(), 0u); // Spec §7.2: never NACK a broadcast.
}

TEST_F(NodeSecurity, AttackReservedSuiteIdRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	security::StaticKeyStore keys_b;
	set_static_key_for_suite(keys_b, 1u, kSuiteAes128Gcm);
	BackendHolder bh_b(keys_b);

	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                   SecuritySuite::aes128_gcm_aead(), kMaskAesGcm)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);

	for (std::uint8_t bad_suite :
	     { std::uint8_t{ 0x0u }, std::uint8_t{ 0x6u }, std::uint8_t{ 0xFu } }) {
		std::array<std::uint8_t, 64u> buf{};
		MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		CommonHeader hdr{};
		hdr.destination = NodeId(2u);
		hdr.sender = NodeId(1u);
		hdr.sequence = SequenceNumber(1u);
		hdr.epoch = RestartEpoch(1u);
		hdr.ack_requested = true;
		SecuritySection sec{};
		sec.suite = make_suite(bad_suite);
		sec.key_id = 1u;
		sec.crypto_seq = CryptoSequence(1u);
		RequestSection req{};
		req.srv = ApplicationService::message();
		req.tx_id = TransactionId(1u);
		req.endpoint_id = EndpointId(1u);
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);
		ASSERT_EQ(mb.write_security(sec), Status::Ok);
		ASSERT_EQ(mb.write_section(req), Status::Ok);

		ASSERT_EQ(
			tr_a.send_unicast(SimNetwork::make_addr(2u), mb.written(), Priority::default_value()),
			Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
		tr_a.clear_rx();
		EXPECT_EQ(echo_b.calls, 0u)
			<< "Reserved suite " << static_cast<int>(bad_suite) << " was accepted";
	}
}

#if LICOM_INCLUDE_SUITE_CRC32

TEST_F(NodeSecurity, Crc32IgnoresKeyIdAndCryptoSeq) {
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node client(tr_a, clk, st_a, rng);
	licom::Node server(tr_b, clk, st_b, rng);

	ASSERT_EQ(client.init(make_sec_cfg(NodeId(1u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	ASSERT_EQ(server.init(make_sec_cfg(NodeId(2u), SecurityPolicy::Integrity,
	                                   SecuritySuite::crc32_integrity(), kMaskCrc32)),
	          Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId(2u);
	hdr.sender = NodeId(1u);
	hdr.sequence = SequenceNumber(42u);
	hdr.epoch = client.state().self_epoch;
	hdr.ack_requested = true;
	SecuritySection sec{};
	sec.suite = SecuritySuite::crc32_integrity();
	sec.key_id = 0xABu;                           // non-zero, should be ignored
	sec.crypto_seq = CryptoSequence(0x12345678u); // non-zero, should be ignored
	RequestSection req{};
	req.srv = ApplicationService::message();
	req.tx_id = TransactionId(1u);
	req.endpoint_id = EndpointId(1u);
	req.payload = as_bytes(kSecretMarker);

	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	ASSERT_EQ(mb.write_security(sec), Status::Ok);
	ASSERT_EQ(mb.write_section(req), Status::Ok);

	const std::size_t written_len = mb.size();
	const helpers::Span<const std::uint8_t> aad(buf.data(), helpers::kAadSize);
	const helpers::Span<const std::uint8_t> payload(buf.data() + helpers::kAadSize,
	                                                written_len - helpers::kAadSize);
	const helpers::Span<std::uint8_t> tag_out(buf.data() + written_len, 4u);
	ASSERT_EQ(security::write_crc32_tag(aad, payload, tag_out), Status::Ok);

	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), Bytes(buf.data(), written_len + 4u),
	                            Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 1u);
}

#endif // LICOM_INCLUDE_SUITE_CRC32

TEST_F(NodeSecurity, EdgeKeySelectionPrecedenceHwOverIdOverTagOverShared) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	const std::array<std::uint8_t, 4u> raw_hw_b{ 0x11u, 0x22u, 0x33u, 0x44u };
	HardwareId hw_b{};
	ASSERT_TRUE(hw_b.assign(as_bytes(raw_hw_b)));
	constexpr std::uint8_t tag_b = 0x07u;

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;

	// Insert in reverse specificity order (shared -> tag -> peer -> hw).
	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_TAG_KEY(2u, 0x07u, kAes128Key),
	                  LICOM_DEFINE_PEER_KEY(3u, 2u, kAes128Key));
	interfaces::KeyMetadata hw_meta{};
	hw_meta.hw_id = hw_b;
	ASSERT_EQ(keys_a.add_key(4u, as_bytes(kAltAes128Key), hw_meta), Status::Ok);

	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_KEY(4u, kAltAes128Key));

	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);
	SpyCryptoBackend spy_a(bh_a.backend);

	licom::Node client(tr_a, clk, st_a, rng, &spy_a, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_b.capabilities.tag = tag_b;
	ASSERT_TRUE(cfg_b.hardware_id.assign(as_bytes(raw_hw_b)));

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	spy_a.reset_stats();
	RespCapture cap;
	RequestOptions opts{};
	opts.user_ctx = &cap;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::Ok);
	ASSERT_EQ(spy_a.seal_records().size(), 1u);
	EXPECT_EQ(spy_a.seal_records().front().key_id, 4u);

	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_TRUE(cap.got_response);
	EXPECT_EQ(echo_b.calls, 1u);
}

TEST_F(NodeSecurity, AttackRxKeyHwIdAndTagMismatchRejected) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUITE_AES128_GCM_AEAD);
	REQUIRE_CONFIG(config::kMaxDynamicSecurityKeys >= 1u);
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	const std::array<std::uint8_t, 4u> raw_hw_a{ 0xAAu, 0xBBu, 0xCCu, 0xDDu };
	const std::array<std::uint8_t, 4u> raw_hw_wrong{ 0xDEu, 0xADu, 0xBEu, 0xEFu };
	HardwareId hw_wrong{};
	ASSERT_TRUE(hw_wrong.assign(as_bytes(raw_hw_wrong)));

	security::StaticKeyStore keys_a;
	security::StaticKeyStore keys_b;

	LICOM_DEFINE_KEYS(keys_a, LICOM_DEFINE_KEY(3u, kAes128Key), LICOM_DEFINE_KEY(1u, kAes128Key),
	                  LICOM_DEFINE_KEY(2u, kAltAes128Key));
	LICOM_DEFINE_KEYS(keys_b, LICOM_DEFINE_KEY(3u, kAes128Key),
	                  LICOM_DEFINE_TAG_KEY(2u, 0x99u, kAltAes128Key));
	interfaces::KeyMetadata wrong_hw_meta{};
	wrong_hw_meta.hw_id = hw_wrong;
	ASSERT_EQ(keys_b.add_key(1u, as_bytes(kAes128Key), wrong_hw_meta), Status::Ok);

	BackendHolder bh_a(keys_a);
	BackendHolder bh_b(keys_b);

	licom::Node client(tr_a, clk, st_a, rng, &bh_a.backend, &keys_a);
	licom::Node server(tr_b, clk, st_b, rng, &bh_b.backend, &keys_b);

	NodeConfig cfg_a = make_sec_cfg(NodeId(1u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);
	cfg_a.capabilities.tag = 0x05u;
	ASSERT_TRUE(cfg_a.hardware_id.assign(as_bytes(raw_hw_a)));

	NodeConfig cfg_b = make_sec_cfg(NodeId(2u), SecurityPolicy::Confidentiality,
	                                SecuritySuite::aes128_gcm_aead(), kMaskAesGcm);

	ASSERT_EQ(client.init(cfg_a), Status::Ok);
	ASSERT_EQ(server.init(cfg_b), Status::Ok);
	bind_echo(server, ep_b, echo_b);
	exchange_adv(client, server);

	// Key 1 has mismatched hw_id on server -> rejected.
	RespCapture cap_hw;
	RequestOptions opts_hw{};
	opts_hw.user_ctx = &cap_hw;
	opts_hw.key_id = 1u;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_hw),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);

	// Key 2 has mismatched tag on server -> rejected.
	RespCapture cap_tag;
	RequestOptions opts_tag{};
	opts_tag.user_ctx = &cap_tag;
	opts_tag.key_id = 2u;
	ASSERT_EQ(client.request(NodeId(2u), EndpointId(1u), as_bytes(kSecretMarker),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts_tag),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(echo_b.calls, 0u);
}

#else // !(LICOM_ENABLE_SECURITY  && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE)

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;
	using namespace licom::wire;

	using Bytes = helpers::Span<const std::uint8_t>;
} // namespace

TEST(NodeSecurityDisabled, IncomingSecuritySectionReturnsUnsupportedNack) {
	SimClock clk;
	SimRandom rng{ 701u };
	SimNetwork net{ &clk, &rng };
	SimStorage st;
	auto& tr_a = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_b = net.add_node(SimNetwork::make_addr(2u));

	licom::Node server(tr_b, clk, st, rng);
	ASSERT_EQ(server.init(make_quiet_cfg(NodeId(2u))), Status::Ok);

	std::array<std::uint8_t, 64u> buf{};
	MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
	CommonHeader hdr{};
	hdr.destination = NodeId(2u);
	hdr.sender = NodeId(1u);
	hdr.sequence = SequenceNumber(1u);
	hdr.epoch = RestartEpoch(1u);
	hdr.ack_requested = true;
	SecuritySection sec{};
	sec.suite = SecuritySuite::crc32_integrity();
	RequestSection req{};
	req.srv = ApplicationService::message();
	req.tx_id = TransactionId(1u);
	req.endpoint_id = EndpointId(1u);
	ASSERT_EQ(mb.write_header(hdr), Status::Ok);
	ASSERT_EQ(mb.write_security(sec), Status::Ok);
	ASSERT_EQ(mb.write_section(req), Status::Ok);

	ASSERT_EQ(tr_a.send_unicast(SimNetwork::make_addr(2u), mb.written(), Priority::default_value()),
	          Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(server.poll(), Status::Ok);
	}

	std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx{};
	std::size_t rx_len = 0u;
	state::LinkAddress src{};
	ASSERT_EQ(tr_a.receive(helpers::Span<std::uint8_t>(rx.data(), rx.size()), rx_len, src),
	          Status::Ok);
	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(Bytes(rx.data(), rx_len), view), Status::Ok);
	SectionIterator it(view.sections);
	ParsedSection parsed{};
	ASSERT_EQ(it.next(parsed), Status::Ok);
	ASSERT_EQ(parsed.type, SectionType::Ack);
	EXPECT_TRUE(parsed.data.ack.nack);
	EXPECT_EQ(parsed.data.ack.reason, NackReason::security());
}

#endif // LICOM_ENABLE_SECURITY
