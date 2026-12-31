#include <gtest/gtest.h>

#if LICOM_ENABLE_DIAG

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/diag.hpp"
#include "licom/services/diag_client.hpp"
#include "licom/simpleargs/writer.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD
#include "licom/security/key_store.hpp"
#if LICOM_TEST_WITH_MBEDTLS
#include "licom/mbedtls_crypto.hpp"
#else
#include "sim/sim_crypto.hpp"
#endif
#endif

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;

	using Bytes = helpers::Span<const std::uint8_t>;

	// ---- Server health / reset hooks ----

	services::HealthState g_health = services::HealthState::ok();
	int g_reset_calls = 0;

	services::HealthState custom_health_cb(void*) {
		return g_health;
	}

	void custom_reset_cb(void*) {
		++g_reset_calls;
	}

	// ---- Custom DIAG endpoint (0x8000+) ----

	ResponseStatus custom_diag_echo(Bytes payload, helpers::Span<std::uint8_t> out,
	                                std::size_t& out_len, const RequestRxContext&) {
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	// ---- Client capture ----

	struct DiagCapture {
		bool got_ok = false;
		bool got_app_err = false;
		bool got_net_err = false;

		std::vector<std::uint8_t> echo_payload{};
		services::DiagStatus status_val{};
		services::DiagCounters counters_val{};
		services::DiagVersion version_val{};

		ResponseStatus resp_status{};
		NackReason fail_reason{};
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		std::vector<std::uint8_t> err_payload{};

		void reset() {
			*this = DiagCapture{};
		}
	};

	DiagCapture g_cap;

	struct ConcurrentCapture {
		bool got_status = false;
		bool got_counters = false;
		bool got_version = false;
		services::DiagStatus status{};
		services::DiagCounters counters{};
		services::DiagVersion version{};
		TransactionId tx_status{};
		TransactionId tx_counters{};
		TransactionId tx_version{};

		void reset() {
			*this = ConcurrentCapture{};
		}
	};

	ConcurrentCapture g_conc;

	void on_echo_ok(Bytes payload) {
		g_cap.got_ok = true;
		g_cap.echo_payload.assign(payload.begin(), payload.end());
	}

	void on_echo_ok_ctx(Bytes payload, const ResponseRxContext& ctx) {
		on_echo_ok(payload);
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_status_ok(const services::DiagStatus& s) {
		g_cap.got_ok = true;
		g_cap.status_val = s;
	}

	void on_status_ok_ctx(const services::DiagStatus& s, const ResponseRxContext& ctx) {
		on_status_ok(s);
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_counters_ok(const services::DiagCounters& c) {
		g_cap.got_ok = true;
		g_cap.counters_val = c;
	}

	void on_counters_ok_ctx(const services::DiagCounters& c, const ResponseRxContext& ctx) {
		on_counters_ok(c);
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_version_ok(const services::DiagVersion& v) {
		g_cap.got_ok = true;
		g_cap.version_val = v;
	}

	void on_version_ok_ctx(const services::DiagVersion& v, const ResponseRxContext& ctx) {
		on_version_ok(v);
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_reset_ok() {
		g_cap.got_ok = true;
	}

	void on_reset_ok_ctx(const ResponseRxContext& ctx) {
		g_cap.got_ok = true;
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_app_err(ResponseStatus status, Bytes payload) {
		g_cap.got_app_err = true;
		g_cap.resp_status = status;
		g_cap.err_payload.assign(payload.begin(), payload.end());
	}

	void on_app_err_ctx(ResponseStatus status, Bytes payload, const ResponseRxContext& ctx) {
		on_app_err(status, payload);
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_net_err(NackReason reason, const RequestFailureContext& ctx) {
		g_cap.got_net_err = true;
		g_cap.fail_reason = reason;
		g_cap.peer = ctx.dest;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_conc_status_ok(const services::DiagStatus& s, const ResponseRxContext& ctx) {
		g_conc.got_status = true;
		g_conc.status = s;
		g_conc.tx_status = ctx.tx_id;
	}

	void on_conc_counters_ok(const services::DiagCounters& c, const ResponseRxContext& ctx) {
		g_conc.got_counters = true;
		g_conc.counters = c;
		g_conc.tx_counters = ctx.tx_id;
	}

	void on_conc_version_ok(const services::DiagVersion& v, const ResponseRxContext& ctx) {
		g_conc.got_version = true;
		g_conc.version = v;
		g_conc.tx_version = ctx.tx_id;
	}

	class NodeDiag : public ::testing::Test {
	protected:
		const NodeId server_id{ 10u };
		const NodeId client_id{ 20u };
		const RestartEpoch fake_epoch{ 1u };

		SimClock clk;
		SimRandom rng{ 1u };
		SimNetwork net{ &clk, &rng };

		SimStorage st_srv, st_cli;
		const state::LinkAddress srv_addr = SimNetwork::make_addr(1u);
		const state::LinkAddress cli_addr = SimNetwork::make_addr(2u);
		SimTransport& tr_srv = net.add_node(srv_addr);
		SimTransport& tr_cli = net.add_node(cli_addr);

		licom::Node server{ tr_srv, clk, st_srv, rng };
		licom::Node client{ tr_cli, clk, st_cli, rng };

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		void SetUp() override {
			g_cap.reset();
			g_conc.reset();
			g_health = services::HealthState::ok();
			g_reset_calls = 0;
		}

		void connect(std::uint32_t timeout_ms = 2000u) {
			ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
			auto cli_cfg = make_quiet_cfg(client_id);
			cli_cfg.request_timeout_ms = timeout_ms;
			ASSERT_EQ(client.init(cli_cfg), Status::Ok);
			ASSERT_EQ(server.advertise(60u), Status::Ok);
			ASSERT_EQ(client.advertise(60u), Status::Ok);
			poll_both();
		}

		void connect_with_cfg(const NodeConfig& srv_cfg, std::uint32_t timeout_ms = 2000u) {
			ASSERT_EQ(server.init(srv_cfg), Status::Ok);
			auto cli_cfg = make_quiet_cfg(client_id);
			cli_cfg.request_timeout_ms = timeout_ms;
			ASSERT_EQ(client.init(cli_cfg), Status::Ok);
			ASSERT_EQ(server.advertise(60u), Status::Ok);
			ASSERT_EQ(client.advertise(60u), Status::Ok);
			poll_both();
		}

		void poll_both() {
			ASSERT_EQ(server.poll(), Status::Ok);
			ASSERT_EQ(client.poll(), Status::Ok);
		}

		void expect_idle() {
			EXPECT_EQ(client.state().requests.size(), 0u);
			EXPECT_EQ(client.state().inflight.size(), 0u);
		}

		wire::CommonHeader header(NodeId from, NodeId to, std::uint16_t seq,
		                          bool ack_req = true) const {
			wire::CommonHeader hdr{};
			hdr.sender = from;
			hdr.destination = to;
			hdr.sequence = SequenceNumber(seq);
			hdr.epoch = client.state().self_epoch;
			hdr.ack_requested = ack_req;
			return hdr;
		}

		void send_raw_diag_req(EndpointId ep, Bytes payload, std::uint16_t seq = 50u,
		                       std::uint8_t tx_id = 1u) {
			wire::RequestSection req{};
			req.srv = ApplicationService::diagnostics();
			req.tx_id = TransactionId(tx_id);
			req.endpoint_id = ep;
			req.payload = payload;

			std::array<std::uint8_t, LICOM_MAX_MESSAGE> buf{};
			wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			ASSERT_EQ(mb.write_header(header(client_id, server_id, seq)), Status::Ok);
			ASSERT_EQ(mb.write_section(req), Status::Ok);
			ASSERT_EQ(tr_cli.send_unicast(srv_addr, mb.written(), Priority::default_value()),
			          Status::Ok);
		}

		std::vector<wire::ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}
	};

} // namespace

// ---- Standard endpoints (0x0000 - 0x0004) ----

TEST_F(NodeDiag, EchoRoundTripAndEmptyPayload) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 5u> data{ 0xDEu, 0xADu, 0xBEu, 0xEFu, 0x42u };

	ASSERT_EQ((client.diag_echo<on_echo_ok_ctx>(server_id, as_bytes(data))), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::diagnostics());
	ASSERT_EQ(g_cap.echo_payload.size(), data.size());
	EXPECT_TRUE(std::equal(g_cap.echo_payload.begin(), g_cap.echo_payload.end(), data.begin()));
	expect_idle();

	// Empty payload echo
	g_cap.reset();
	ASSERT_EQ((client.diag_echo<on_echo_ok>(server_id, Bytes{})), Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.echo_payload.empty());
	expect_idle();
}

TEST_F(NodeDiag, StatusReportsUptimePeersAndDefaultOkHealth) {
	ASSERT_NO_FATAL_FAILURE(connect());
	clk.advance_ms(1234u);

	ASSERT_EQ((client.diag_status<on_status_ok_ctx>(server_id)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::diagnostics());
	EXPECT_GE(g_cap.status_val.uptime_ms, 1234u);
	EXPECT_EQ(g_cap.status_val.health, services::HealthState::ok());
	EXPECT_EQ(g_cap.status_val.active_peers, 1u);
	expect_idle();
}

TEST_F(NodeDiag, StatusUsesCustomHealthCallback) {
	auto srv_cfg = make_quiet_cfg(server_id);
	srv_cfg.diag.health_cb = &custom_health_cb;
	ASSERT_NO_FATAL_FAILURE(connect_with_cfg(srv_cfg));

	g_health = services::HealthState::degraded();
	ASSERT_EQ((client.diag_status<on_status_ok>(server_id)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.status_val.health, services::HealthState::degraded());
	expect_idle();
}

TEST_F(NodeDiag, VersionReportsProtocolAndFirmwareMetadata) {
	auto srv_cfg = make_quiet_cfg(server_id);
	srv_cfg.diag.firmware_version = 0x01020304u;
	srv_cfg.diag.build_hash = 0xCAFEBABEu;
	ASSERT_NO_FATAL_FAILURE(connect_with_cfg(srv_cfg));

	ASSERT_EQ((client.diag_version<on_version_ok_ctx>(server_id)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::diagnostics());
	EXPECT_EQ(g_cap.version_val.protocol_major, config::kProtocolVersionMajor);
	EXPECT_EQ(g_cap.version_val.protocol_minor, config::kProtocolVersionMinor);
	EXPECT_EQ(g_cap.version_val.firmware_version, 0x01020304u);
	EXPECT_EQ(g_cap.version_val.build_hash, 0xCAFEBABEu);
	expect_idle();
}

TEST_F(NodeDiag, ResetWithValidMagicSucceedsAndInvokesCallback) {
	auto srv_cfg = make_quiet_cfg(server_id);
	srv_cfg.diag.reset_cb = &custom_reset_cb;
	ASSERT_NO_FATAL_FAILURE(connect_with_cfg(srv_cfg));

	ASSERT_EQ((client.diag_reset<on_reset_ok_ctx, on_app_err, on_net_err>(server_id)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::diagnostics());
	EXPECT_EQ(g_reset_calls, 1);
	expect_idle();
}

TEST_F(NodeDiag, ResetWithoutCallbackFailsWithAppError) {
	ASSERT_NO_FATAL_FAILURE(connect()); // reset_cb == nullptr

	ASSERT_EQ((client.diag_reset<on_reset_ok, on_app_err>(server_id)), Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.resp_status, ResponseStatus::error());
	EXPECT_EQ(g_reset_calls, 0);
	expect_idle();
}

TEST_F(NodeDiag, ResetWithWrongOrMalformedMagicIsRejected) {
	auto srv_cfg = make_quiet_cfg(server_id);
	srv_cfg.diag.reset_cb = &custom_reset_cb;
	ASSERT_NO_FATAL_FAILURE(connect_with_cfg(srv_cfg));

	// Wrong u32 magic token
	std::array<std::uint8_t, 8u> bad_buf{};
	wire::Writer wr(bad_buf.data(), bad_buf.size());
	simpleargs::ArgsWriter aw(wr);
	aw.put(std::uint32_t{ 0xDEADBEEFu });
	ASSERT_TRUE(aw.ok());
	send_raw_diag_req(EndpointId(services::kDiagResetEndpointId), Bytes(bad_buf.data(), wr.size()),
	                  51u, 1u);
	ASSERT_EQ(server.poll(), Status::Ok);

	auto frame = next_frame(tr_cli);
	ASSERT_GE(frame.size(), 1u);
	const auto& resp = (frame[0].type == wire::SectionType::Response) ? frame[0] : frame[1];
	EXPECT_EQ(resp.data.response.status, ResponseStatus::error());
	EXPECT_EQ(g_reset_calls, 0);

	// Empty / missing magic token
	send_raw_diag_req(EndpointId(services::kDiagResetEndpointId), Bytes{}, 52u, 2u);
	ASSERT_EQ(server.poll(), Status::Ok);

	frame = next_frame(tr_cli);
	ASSERT_GE(frame.size(), 1u);
	const auto& resp2 = (frame[0].type == wire::SectionType::Response) ? frame[0] : frame[1];
	EXPECT_EQ(resp2.data.response.status, ResponseStatus::error());
	EXPECT_EQ(g_reset_calls, 0);
}

TEST_F(NodeDiag, CountersReflectTxRxRetriesDuplicatesNacksAndTimeouts) {
	ASSERT_NO_FATAL_FAILURE(connect(300u));

	// 1. Trigger a not_found NACK on an unknown custom DIAG endpoint
	send_raw_diag_req(EndpointId(0x9000u), Bytes{}, 60u, 9u);
	ASSERT_EQ(server.poll(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_GE(server.local_diag_counters().nacks_sent, 1u);
	EXPECT_GE(client.local_diag_counters().nacks_received, 1u);
	EXPECT_GE(server.local_diag_counters().rx_messages, 1u);
	EXPECT_GE(client.local_diag_counters().tx_messages, 1u);

	// 2. Duplicate suppression on server
	const std::array<std::uint8_t, 2u> ping{ 0x01u, 0x02u };
	net.config().dup_rate = 1.0;
	ASSERT_EQ((client.diag_echo<on_echo_ok>(server_id, as_bytes(ping))), Status::Ok);
	net.config().dup_rate = 0.0;
	for (int step = 0; step < 50 && !g_cap.got_ok; ++step) {
		clk.advance_ms(10u);
		client.tick();
		server.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}
	EXPECT_GE(server.local_diag_counters().duplicates_suppressed, 1u);

	// 3. Query server counters over DIAG COUNTERS (0x0002)
	g_cap.reset();
	ASSERT_EQ((client.diag_counters<on_counters_ok_ctx>(server_id)), Status::Ok);
	for (int step = 0; step < 50 && !g_cap.got_ok; ++step) {
		clk.advance_ms(10u);
		client.tick();
		server.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	// 4. Retransmission + request timeout on client
	g_cap.reset();
	ASSERT_EQ((client.diag_status<on_status_ok, on_app_err, on_net_err>(server_id)), Status::Ok);
	clk.advance_ms(400u); // server never polled
	client.tick();
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_GE(client.local_diag_counters().request_timeouts, 1u);
	expect_idle();
}

TEST_F(NodeDiag, CustomDiagEndpointDispatchesNormally) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<state::EndpointEntry, 1u> custom{ { EndpointId(0x8001u), &custom_diag_echo,
		                                                 nullptr, false } };
	server.set_diag_endpoints(
		helpers::Span<const state::EndpointEntry>(custom.data(), custom.size()));

	const std::array<std::uint8_t, 3u> data{ 0xAAu, 0xBBu, 0xCCu };
	send_raw_diag_req(EndpointId(0x8001u), as_bytes(data), 70u, 3u);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 2u);
	ASSERT_EQ(frame[1].type, wire::SectionType::Response);
	EXPECT_EQ(frame[1].data.response.status, ResponseStatus::ok());
	ASSERT_EQ(frame[1].data.response.payload.size(), data.size());
	EXPECT_TRUE(std::equal(frame[1].data.response.payload.begin(),
	                       frame[1].data.response.payload.end(), data.begin()));
}

TEST_F(NodeDiag, UnknownDiagEndpointReturnsNotFoundNack) {
	ASSERT_NO_FATAL_FAILURE(connect());
	send_raw_diag_req(EndpointId(0x9999u), Bytes{}, 71u, 4u);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 1u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
	EXPECT_TRUE(frame[0].data.ack.nack);
	EXPECT_EQ(frame[0].data.ack.reason, NackReason::not_found());
}

TEST_F(NodeDiag, ConcurrentInFlightDiagRequestsRouteCorrectly) {
	ASSERT_NO_FATAL_FAILURE(connect());

	ASSERT_EQ((client.diag_status<on_conc_status_ok>(server_id)), Status::Ok);
	ASSERT_EQ((client.diag_counters<on_conc_counters_ok>(server_id)), Status::Ok);
	ASSERT_EQ((client.diag_version<on_conc_version_ok>(server_id)), Status::Ok);

	for (int step = 0;
	     step < 50 && (!g_conc.got_status || !g_conc.got_counters || !g_conc.got_version); ++step) {
		clk.advance_ms(10u);
		client.tick();
		server.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	EXPECT_TRUE(g_conc.got_status);
	EXPECT_TRUE(g_conc.got_counters);
	EXPECT_TRUE(g_conc.got_version);
	EXPECT_NE(g_conc.tx_status, g_conc.tx_counters);
	EXPECT_NE(g_conc.tx_status, g_conc.tx_version);
	EXPECT_NE(g_conc.tx_counters, g_conc.tx_version);
	expect_idle();
}

TEST_F(NodeDiag, DroppedFirstRequestRetriesAndSucceeds) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u));

	bool dropped_once = false;
	net.set_drop_predicate([&dropped_once](const SimPacket&) {
		if (!dropped_once) {
			dropped_once = true;
			return true;
		}
		return false;
	});

	ASSERT_EQ((client.diag_version<on_version_ok, on_app_err, on_net_err>(server_id)), Status::Ok);
	net.set_drop_predicate(nullptr);
	EXPECT_TRUE(dropped_once);

	for (int step = 0; step < 200 && !g_cap.got_ok && !g_cap.got_net_err; ++step) {
		clk.advance_ms(50u);
		client.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_GE(client.local_diag_counters().retransmissions, 1u);
	expect_idle();
}

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING &&          \
	LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
TEST_F(NodeDiag, SecuredDiagStatusOverAes128GcmRoundTrip) {
	constexpr std::array<std::uint8_t, 16u> kKey{
		0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
		0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 0x10u,
	};
	const auto mask = static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());

	security::StaticKeyStore keys_srv;
	security::StaticKeyStore keys_cli;
	LICOM_DEFINE_KEYS(keys_srv, LICOM_DEFINE_KEY(1u, kKey));
	LICOM_DEFINE_KEYS(keys_cli, LICOM_DEFINE_KEY(1u, kKey));

#if LICOM_TEST_WITH_MBEDTLS
	backends::MbedTlsCryptoBackend crypto_srv(keys_srv);
	backends::MbedTlsCryptoBackend crypto_cli(keys_cli);
#else
	SimCryptoBackend crypto_srv;
	SimCryptoBackend crypto_cli;
#endif

	licom::Node sec_srv(tr_srv, clk, st_srv, rng, &crypto_srv, &keys_srv);
	licom::Node sec_cli(tr_cli, clk, st_cli, rng, &crypto_cli, &keys_cli);

	auto cfg_srv = make_quiet_cfg(server_id);
	cfg_srv.clock_synchronized = true;
	cfg_srv.capabilities.sreq = SecurityPolicy::Confidentiality;
	cfg_srv.capabilities.spref = SecuritySuite::aes128_gcm_aead();
	cfg_srv.capabilities.suite_mask = mask;
	auto cfg_cli = make_quiet_cfg(client_id);
	cfg_cli.clock_synchronized = true;
	cfg_cli.capabilities = cfg_srv.capabilities;

	ASSERT_EQ(sec_srv.init(cfg_srv), Status::Ok);
	ASSERT_EQ(sec_cli.init(cfg_cli), Status::Ok);
	ASSERT_EQ(sec_srv.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_cli.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	ASSERT_EQ((sec_cli.diag_status<on_status_ok_ctx, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status_val.health, services::HealthState::ok());
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::diagnostics());
}

#endif // LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING &&          \
	LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE 

TEST_F(NodeDiag, DuplicateResetRunsCallbackOnlyOnce) {
	auto srv_cfg = make_quiet_cfg(server_id);
	srv_cfg.diag.reset_cb = &custom_reset_cb;
	ASSERT_NO_FATAL_FAILURE(connect_with_cfg(srv_cfg));

	std::array<std::uint8_t, simpleargs::encoded_size(simpleargs::Type::u32())> magic_buf{};
	wire::Writer wr(magic_buf.data(), magic_buf.size());
	simpleargs::ArgsWriter aw(wr);
	aw.put(services::kDiagResetMagic);
	ASSERT_TRUE(aw.ok());
	const Bytes magic_bytes(magic_buf.data(), wr.size());

	send_raw_diag_req(EndpointId(services::kDiagResetEndpointId), magic_bytes, 80u, 1u);
	ASSERT_EQ(server.poll(), Status::Ok); // dispatches first copy & calls mark_seen()

	send_raw_diag_req(EndpointId(services::kDiagResetEndpointId), magic_bytes, 80u, 1u);
	ASSERT_EQ(server.poll(), Status::Ok); // now hits dup_window -> Duplicate -> increments counter

	EXPECT_EQ(g_reset_calls, 1);
	EXPECT_GE(server.local_diag_counters().duplicates_suppressed, 1u);

	EXPECT_EQ(g_reset_calls, 1);
	EXPECT_GE(server.local_diag_counters().duplicates_suppressed, 1u);
}

TEST_F(NodeDiag, InvalidFrameIncrementsRxDroppedInvalid) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const auto before = server.local_diag_counters().rx_dropped_invalid;

	// Truncated garbage frame smaller than CommonHeader
	const std::array<std::uint8_t, 3u> garbage{ 0xFFu, 0x00u, 0xAAu };
	ASSERT_EQ(tr_cli.send_unicast(srv_addr, as_bytes(garbage), Priority::default_value()),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_GT(server.local_diag_counters().rx_dropped_invalid, before);
}

TEST_F(NodeDiag, ExceedMaxRequestsIncrementsResourceDrops) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const auto before = client.local_diag_counters().resource_drops;

	for (std::size_t i = 0u; i < config::kMaxRequests; ++i) {
		ASSERT_EQ((client.diag_status<on_status_ok>(server_id)), Status::Ok);
	}
	EXPECT_EQ((client.diag_status<on_status_ok>(server_id)), Status::NoResources);
	EXPECT_GE(client.local_diag_counters().resource_drops, before + 1u);
}

TEST_F(NodeDiag, OversizedEchoPayloadFailsLocallyWithTooLarge) {
	ASSERT_NO_FATAL_FAILURE(connect());
	std::array<std::uint8_t, LICOM_MAX_MESSAGE> huge{};
	EXPECT_EQ((client.diag_echo<on_echo_ok, on_app_err, on_net_err>(server_id, as_bytes(huge))),
	          Status::BufferFull);
	expect_idle();
}

TEST_F(NodeDiag, AppErrorWithoutHandlerIsIgnored) {
	ASSERT_NO_FATAL_FAILURE(connect()); // reset_cb == nullptr

	ASSERT_EQ((client.diag_reset<on_reset_ok>(server_id)), Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeDiag, TwoArgNetErrOnlyIgnoresAppError) {
	ASSERT_NO_FATAL_FAILURE(connect()); // reset_cb == nullptr

	ASSERT_EQ((client.diag_reset<on_reset_ok, on_net_err>(server_id)), Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeDiag, TwoArgAppErrOnlyIgnoresTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect(200u));

	ASSERT_EQ((client.diag_status<on_status_ok, on_app_err>(server_id)), Status::Ok);
	clk.advance_ms(300u); // server never polled
	client.tick();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeDiag, MalformedStatusCountersVersionRepliesTriggerAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 2u> junk{ 0xFFu, 0xFEu };
	state::SectionModifiers empty_mods{};
	ResponseRxContext ctx{ server_id, ApplicationService::diagnostics(), {}, empty_mods };

	services::diag_status_thunk<on_status_ok, on_app_err_ctx, on_net_err>(ResponseStatus::ok(),
	                                                                      as_bytes(junk), ctx);
	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.resp_status, ResponseStatus::bad_args());

	g_cap.reset();
	services::diag_counters_thunk<on_counters_ok, on_app_err_ctx, on_net_err>(ResponseStatus::ok(),
	                                                                          as_bytes(junk), ctx);
	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.resp_status, ResponseStatus::bad_args());

	g_cap.reset();
	services::diag_version_thunk<on_version_ok, on_app_err_ctx, on_net_err>(ResponseStatus::ok(),
	                                                                        as_bytes(junk), ctx);
	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.resp_status, ResponseStatus::bad_args());
}

TEST_F(NodeDiag, CustomDiagEndpointErrorResponsePropagates) {
	ASSERT_NO_FATAL_FAILURE(connect());
	auto err_handler = [](Bytes, helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                      const RequestRxContext&) -> ResponseStatus {
		out[0] = 0xE1u;
		out_len = 1u;
		return ResponseStatus::error();
	};
	const std::array<state::EndpointEntry, 1u> custom{ { EndpointId(0x8002u), err_handler, nullptr,
		                                                 false } };
	server.set_diag_endpoints(
		helpers::Span<const state::EndpointEntry>(custom.data(), custom.size()));

	send_raw_diag_req(EndpointId(0x8002u), Bytes{}, 72u, 5u);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 2u);
	ASSERT_EQ(frame[1].type, wire::SectionType::Response);
	EXPECT_EQ(frame[1].data.response.status, ResponseStatus::error());
	ASSERT_EQ(frame[1].data.response.payload.size(), 1u);
	EXPECT_EQ(frame[1].data.response.payload[0], 0xE1u);
}

#endif // LICOM_ENABLE_DIAG
