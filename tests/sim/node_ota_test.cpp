#include <gtest/gtest.h>

#if LICOM_ENABLE_OTA

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "licom/helpers/endian.hpp"
#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/diag.hpp"
#include "licom/services/diag_client.hpp"
#include "licom/services/ota.hpp"
#include "licom/services/ota_client.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_ota_storage.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;

	using Bytes = helpers::Span<const std::uint8_t>;

	struct OtaCapture {
		bool got_ok = false;
		bool got_app_err = false;
		bool got_net_err = false;

		services::OtaBeginResult begin_res{};
		std::uint32_t next_offset = 0u;
		ResponseStatus resp_status{};
		NackReason fail_reason{};

		services::DiagStatus diag_status{};
		bool got_diag_ok = false;
		int reset_calls = 0;

		void reset() {
			*this = OtaCapture{};
		}
	};

	OtaCapture g_ota;

	void on_begin_ok(const services::OtaBeginResult& res) {
		g_ota.got_ok = true;
		g_ota.begin_res = res;
	}

	void on_chunk_ok(std::uint32_t next_offset) {
		g_ota.got_ok = true;
		g_ota.next_offset = next_offset;
	}

	void on_void_ok() {
		g_ota.got_ok = true;
	}

	void on_app_err(ResponseStatus status, Bytes /*payload*/) {
		g_ota.got_app_err = true;
		g_ota.resp_status = status;
	}

	void on_net_err(NackReason reason, const RequestFailureContext& /*ctx*/) {
		g_ota.got_net_err = true;
		g_ota.fail_reason = reason;
	}

#if LICOM_ENABLE_DIAG
	void on_diag_status_ok(const services::DiagStatus& s) {
		g_ota.got_diag_ok = true;
		g_ota.diag_status = s;
	}

	void on_diag_reset(void*) {
		++g_ota.reset_calls;
	}
#endif

	struct OtaPair {
		SimClock clock{ 1000u };
		SimRandom rand{ 0x11111111u };
		SimNetwork net{ &clock, &rand };
		SimStorage store_a{};
		SimStorage store_b{};
		SimOtaStorage ota_storage{};
		SimTransport& tr_a = net.add_node(SimNetwork::make_addr(1u));
		SimTransport& tr_b = net.add_node(SimNetwork::make_addr(2u));
		licom::Node node_a{ tr_a, clock, store_a, rand };
		licom::Node node_b{ tr_b, clock, store_b, rand };

		void init(std::uint16_t max_rx_b = 0u, std::uint32_t session_timeout_ms = 30000u) {
			g_ota.reset();

			NodeConfig cfg_a = make_quiet_cfg(NodeId(0x0001u));
			cfg_a.capabilities.services = Service::Ota | Service::Diag;

			NodeConfig cfg_b = make_quiet_cfg(NodeId(0x0002u));
			cfg_b.capabilities.services = Service::Ota | Service::Diag;
			cfg_b.capabilities.max_rx = max_rx_b;
			cfg_b.ota.storage = &ota_storage;
			cfg_b.ota.session_timeout_ms = session_timeout_ms;
#if LICOM_ENABLE_DIAG
			cfg_b.diag.firmware_version = 0x00010000u;
			cfg_b.diag.reset_cb = &on_diag_reset;
#endif

			ASSERT_EQ(node_a.init(cfg_a), Status::Ok);
			ASSERT_EQ(node_b.init(cfg_b), Status::Ok);
			ASSERT_EQ(node_a.advertise(60u), Status::Ok);
			ASSERT_EQ(node_b.advertise(60u), Status::Ok);
			pump(4u, 5u);
		}

		void pump(std::uint32_t ticks = 10u, std::uint32_t step_ms = 10u) {
			for (std::uint32_t i = 0u; i < ticks; ++i) {
				(void) node_a.poll();
				(void) node_b.poll();
				node_a.tick();
				node_b.tick();
				clock.advance_ms(step_ms);
			}
		}
	};

	std::vector<std::uint8_t> make_test_image(std::size_t size) {
		std::vector<std::uint8_t> img(size);
		for (std::size_t i = 0u; i < size; ++i) {
			img[i] = static_cast<std::uint8_t>((i * 37u + 13u) & 0xFFu);
		}
		return img;
	}

	std::array<std::uint8_t, 4u> crc32_digest(const std::vector<std::uint8_t>& img) {
		const std::uint32_t crc = SimOtaStorage::compute_crc32(Bytes(img.data(), img.size()));
		std::array<std::uint8_t, 4u> out{};
		helpers::store_le32(out.data(), crc);
		return out;
	}

	TEST(NodeOta, FullUpdateFlowReportsMaintenanceAndResets) {
		OtaPair p;
		p.init();

		const auto img = make_test_image(500u);
		const auto digest = crc32_digest(img);

#if LICOM_ENABLE_DIAG
		ASSERT_EQ((p.node_a.diag_status<&on_diag_status_ok>(NodeId(0x0002u))), Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_diag_ok);
		EXPECT_EQ(g_ota.diag_status.health, services::HealthState::ok());
		g_ota.got_diag_ok = false;
#endif

		const Status s_begin = p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
			NodeId(0x0002u), static_cast<std::uint32_t>(img.size()), 128u, 0x00020000u,
			Bytes(digest.data(), digest.size()));
		ASSERT_EQ(s_begin, Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_FALSE(g_ota.got_app_err);
		EXPECT_FALSE(g_ota.got_net_err);
		const std::uint16_t sid = g_ota.begin_res.session_id;
		const std::uint16_t chunk_sz = g_ota.begin_res.accepted_max_chunk;
		EXPECT_NE(sid, 0u);
		EXPECT_EQ(chunk_sz, 128u);

#if LICOM_ENABLE_DIAG
		ASSERT_EQ((p.node_a.diag_status<&on_diag_status_ok>(NodeId(0x0002u))), Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_diag_ok);
		EXPECT_EQ(g_ota.diag_status.health, services::HealthState::maintenance());
		g_ota.got_diag_ok = false;
#endif

		std::uint32_t offset = 0u;
		while (offset < img.size()) {
			const std::size_t n =
				std::min<std::size_t>(chunk_sz, img.size() - static_cast<std::size_t>(offset));
			g_ota.got_ok = false;
			const Status s_chunk = p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
				NodeId(0x0002u), sid, offset, Bytes(img.data() + offset, n));
			ASSERT_EQ(s_chunk, Status::Ok);
			p.pump();
			ASSERT_TRUE(g_ota.got_ok);
			offset += static_cast<std::uint32_t>(n);
			EXPECT_EQ(g_ota.next_offset, offset);
		}

		g_ota.got_ok = false;
		const Status s_ver =
			p.node_a.ota_verify<&on_void_ok, &on_app_err, &on_net_err>(NodeId(0x0002u), sid);
		ASSERT_EQ(s_ver, Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_TRUE(p.ota_storage.bootable);
		EXPECT_EQ(p.ota_storage.bootable_version, 0x00020000u);
		EXPECT_EQ(p.ota_storage.bootable_image, img);

#if LICOM_ENABLE_DIAG
		ASSERT_EQ((p.node_a.diag_status<&on_diag_status_ok>(NodeId(0x0002u))), Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_diag_ok);
		EXPECT_EQ(g_ota.diag_status.health, services::HealthState::ok());

		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.diag_reset<&on_void_ok>(NodeId(0x0002u))), Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_ok);
		EXPECT_EQ(g_ota.reset_calls, 1);
#endif
	}

	TEST(NodeOta, IdempotentDuplicateAndOutOfOrderChunks) {
		OtaPair p;
		p.init();

		const auto img = make_test_image(200u);
		const auto digest = crc32_digest(img);

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 200u, 100u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		const std::uint16_t sid = g_ota.begin_res.session_id;

		// Write first 100 bytes.
		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), sid, 0u, Bytes(img.data(), 100u))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_EQ(g_ota.next_offset, 100u);

		// Duplicate chunk at offset 0: idempotent, returns 100.
		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), sid, 0u, Bytes(img.data(), 100u))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_EQ(g_ota.next_offset, 100u);

		// Out-of-order chunk at offset 150: does not advance, returns 100.
		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), sid, 150u, Bytes(img.data() + 150u, 50u))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_EQ(g_ota.next_offset, 100u);

		// Complete contiguous chunk at offset 100.
		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), sid, 100u, Bytes(img.data() + 100u, 100u))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_EQ(g_ota.next_offset, 200u);

		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_verify<&on_void_ok, &on_app_err, &on_net_err>(NodeId(0x0002u), sid)),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_TRUE(p.ota_storage.bootable);
	}

	TEST(NodeOta, AcceptedChunkIsClampedByMaxRx) {
		OtaPair p;
		p.init(/*max_rx_b=*/128u);

		const auto img = make_test_image(128u);
		const auto digest = crc32_digest(img);

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 128u, 1024u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		EXPECT_LE(g_ota.begin_res.accepted_max_chunk, 80u);
		EXPECT_GT(g_ota.begin_res.accepted_max_chunk, 0u);
	}

	TEST(NodeOta, VerifyFailureDiscardsImageAndReturnsError) {
		OtaPair p;
		p.init();

		auto img = make_test_image(100u);
		const auto digest = crc32_digest(img);
		img[42] ^= 0xFFu; // Corrupt image

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 100u, 100u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		const std::uint16_t sid = g_ota.begin_res.session_id;

		g_ota.got_ok = false;
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), sid, 0u, Bytes(img.data(), 100u))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);

		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_verify<&on_void_ok, &on_app_err, &on_net_err>(NodeId(0x0002u), sid)),
		          Status::Ok);
		p.pump();
		EXPECT_FALSE(g_ota.got_ok);
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());
		EXPECT_FALSE(p.ota_storage.bootable);
		EXPECT_FALSE(p.ota_storage.in_use);
		EXPECT_GE(p.ota_storage.abort_calls, 1u);
	}

	TEST(NodeOta, AbortReleasesSlotAndAllowsNewSession) {
		OtaPair p;
		p.init();

		const auto img = make_test_image(64u);
		const auto digest = crc32_digest(img);

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 64u, 64u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		const std::uint16_t sid1 = g_ota.begin_res.session_id;

		// Concurrent BEGIN returns negative RESPONSE(ERROR).
		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 64u, 64u, 2u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());

		// Abort first session.
		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_abort<&on_void_ok, &on_app_err, &on_net_err>(NodeId(0x0002u), sid1)),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_ok);
		EXPECT_FALSE(p.ota_storage.in_use);

		// New session succeeds.
		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 64u, 64u, 2u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_ok);
		EXPECT_NE(g_ota.begin_res.session_id, sid1);
	}

	TEST(NodeOta, UnknownOrExpiredSessionReturnsErrorResponse) {
		OtaPair p;
		p.init(/*max_rx_b=*/0u, /*session_timeout_ms=*/200u);

		const auto img = make_test_image(64u);
		const auto digest = crc32_digest(img);

		// Unknown session before BEGIN.
		ASSERT_EQ((p.node_a.ota_chunk<&on_chunk_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 99u, 0u, Bytes(img.data(), 10u))),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());

		// Start session and let it expire.
		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 64u, 64u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		ASSERT_TRUE(g_ota.got_ok);
		const std::uint16_t sid = g_ota.begin_res.session_id;

		p.pump(/*ticks=*/25u, /*step_ms=*/10u);
		EXPECT_FALSE(p.ota_storage.in_use);

		g_ota.reset();
		ASSERT_EQ((p.node_a.ota_verify<&on_void_ok, &on_app_err, &on_net_err>(NodeId(0x0002u), sid)),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());
	}

	TEST(NodeOta, StorageUnavailableAndOversizedReturnErrorResponse) {
		OtaPair p;
		p.init();
		p.ota_storage.max_capacity = 32u;

		const auto img = make_test_image(64u);
		const auto digest = crc32_digest(img);

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 64u, 64u, 1u, Bytes(digest.data(), digest.size()))),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());
	}

	TEST(NodeOta, UnknownOtaEndpointReturnsNotFoundNack) {
		OtaPair p;
		p.init();

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> buf{};
		wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
		wire::CommonHeader hdr{};
		hdr.sender = NodeId(0x0001u);
		hdr.destination = NodeId(0x0002u);
		hdr.epoch = p.node_a.state().self_epoch;
		hdr.sequence = SequenceNumber(99u);
		hdr.ack_requested = true;
		ASSERT_EQ(mb.write_header(hdr), Status::Ok);

		wire::RequestSection req{};
		req.srv = ApplicationService::ota();
		req.endpoint_id = EndpointId(0x1234u);
		req.tx_id = TransactionId(7u);
		ASSERT_EQ(mb.write_section(req), Status::Ok);

		ASSERT_EQ(
			p.tr_a.send_unicast(SimNetwork::make_addr(2u), mb.written(), Priority::lowest()),
			Status::Ok);
		ASSERT_EQ(p.node_b.poll(), Status::Ok);

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;
		const auto frame = licom::test::next_frame(p.tr_a, rx_buf, rx_len);
		ASSERT_EQ(frame.size(), 1u);
		ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
		EXPECT_TRUE(frame[0].data.ack.nack);
		EXPECT_EQ(frame[0].data.ack.reason, NackReason::not_found());
	}

	TEST(NodeOta, BadArgsReturnsBadArgsResponse) {
		OtaPair p;
		p.init();

		ASSERT_EQ((p.node_a.ota_begin<&on_begin_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), 0u, 64u, 1u, Bytes{})),
		          Status::Ok);
		p.pump();
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::bad_args());
	}

	TEST(NodeOta, ManagedOtaUpdateTransfersMultiChunkImage) {
		OtaPair p;
		p.init();

		const auto img = make_test_image(750u);
		const auto digest = crc32_digest(img);

		ASSERT_EQ((p.node_a.ota_update<&on_void_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), Bytes(img.data(), img.size()), 0x00030000u,
					  Bytes(digest.data(), digest.size()), 100u)),
		          Status::Ok);
		EXPECT_TRUE(p.node_a.ota_update_in_progress());

		// Second concurrent managed ota_update is rejected locally with Status::Busy.
		EXPECT_EQ((p.node_a.ota_update<&on_void_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), Bytes(img.data(), img.size()), 0x00030001u,
					  Bytes(digest.data(), digest.size()), 100u)),
		          Status::Busy);

		p.pump(/*ticks=*/30u, /*step_ms=*/10u);
		EXPECT_FALSE(p.node_a.ota_update_in_progress());
		EXPECT_TRUE(g_ota.got_ok);
		EXPECT_FALSE(g_ota.got_app_err);
		EXPECT_FALSE(g_ota.got_net_err);
		EXPECT_TRUE(p.ota_storage.bootable);
		EXPECT_EQ(p.ota_storage.bootable_version, 0x00030000u);
		EXPECT_EQ(p.ota_storage.bootable_image, img);
	}

	TEST(NodeOta, ManagedOtaUpdateHandlesCorruptImageError) {
		OtaPair p;
		p.init();

		auto img = make_test_image(300u);
		const auto digest = crc32_digest(img);
		img[150] ^= 0x5Au;

		ASSERT_EQ((p.node_a.ota_update<&on_void_ok, &on_app_err, &on_net_err>(
					  NodeId(0x0002u), Bytes(img.data(), img.size()), 0x00040000u,
					  Bytes(digest.data(), digest.size()))),
		          Status::Ok);

		p.pump(/*ticks=*/20u, /*step_ms=*/10u);
		EXPECT_FALSE(p.node_a.ota_update_in_progress());
		EXPECT_FALSE(g_ota.got_ok);
		EXPECT_TRUE(g_ota.got_app_err);
		EXPECT_EQ(g_ota.resp_status, ResponseStatus::error());
		EXPECT_FALSE(p.ota_storage.bootable);
	}

} // namespace

#endif // LICOM_ENABLE_OTA
