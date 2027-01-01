#include <gtest/gtest.h>

#include "licom/config.hpp"

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_KEY_PERMISSIONS && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && \
	LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include "licom/helpers/endian.hpp"
#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/security/key_store.hpp"
#include "licom/security/permissions.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

#if LICOM_ENABLE_RPC
#include "licom/services/rpc.hpp"
#endif

#if LICOM_ENABLE_PARAM
#include "licom/services/param.hpp"
#include "licom/services/param_client.hpp"
#endif

#if LICOM_ENABLE_DIAG
#include "licom/services/diag.hpp"
#include "licom/services/diag_client.hpp"
#endif

#if LICOM_ENABLE_OTA
#include "licom/services/ota.hpp"
#include "licom/services/ota_client.hpp"
#include "sim/sim_ota_storage.hpp"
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
	using namespace licom::security;

	using Bytes = helpers::Span<const std::uint8_t>;

	inline constexpr std::uint16_t kMaskAesGcm =
		static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());

	constexpr std::array<std::uint8_t, 16u> kKey1{
		0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
		0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 0x10u,
	};
	constexpr std::array<std::uint8_t, 16u> kKey2{
		0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u, 0x28u,
		0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu, 0x30u,
	};
	constexpr std::array<std::uint8_t, 16u> kKey3{
		0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u, 0x48u,
		0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu, 0x50u,
	};
	constexpr std::array<std::uint8_t, 16u> kKey4{
		0x61u, 0x62u, 0x63u, 0x64u, 0x65u, 0x66u, 0x67u, 0x68u,
		0x69u, 0x6Au, 0x6Bu, 0x6Cu, 0x6Du, 0x6Eu, 0x6Fu, 0x70u,
	};

	inline constexpr std::uint8_t kKeyId1 = 1u;
	inline constexpr std::uint8_t kKeyId2 = 2u;
	inline constexpr std::uint8_t kKeyId3 = 3u;
	inline constexpr std::uint8_t kKeyId4 = 4u;

	constexpr interfaces::KeyMetadata make_meta(KeyPermissions perms) noexcept {
		interfaces::KeyMetadata m{};
		m.allow_tx = true;
		m.allow_rx = true;
		m.permissions = perms;
		return m;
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

	struct Capture {
		bool got_ok = false;
		bool got_app_err = false;
		bool got_net_err = false;
		ResponseStatus status{};
		NackReason fail_reason{};
		std::int32_t i32 = 0;

		void reset() {
			*this = Capture{};
		}
	};

	Capture g_cap;
	std::size_t g_msg_calls = 0u;
	std::size_t g_diag_reset_calls = 0u;
	std::int32_t g_param_val = 7;

	ResponseStatus msg_echo(Bytes payload, helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                        const RequestRxContext&) {
		++g_msg_calls;
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	void on_raw_response(ResponseStatus status, Bytes, const ResponseRxContext&) {
		if (status == ResponseStatus::ok()) {
			g_cap.got_ok = true;
		}
		else {
			g_cap.got_app_err = true;
			g_cap.status = status;
		}
	}

	void on_net_err(NackReason reason, const RequestFailureContext&) {
		g_cap.got_net_err = true;
		g_cap.fail_reason = reason;
	}

	void on_app_err(ResponseStatus status, Bytes) {
		g_cap.got_app_err = true;
		g_cap.status = status;
	}

	void on_i32_ok(std::int32_t v) {
		g_cap.got_ok = true;
		g_cap.i32 = v;
	}

	void on_void_ok() {
		g_cap.got_ok = true;
	}

#if LICOM_ENABLE_RPC
	std::int32_t rpc_add(std::int32_t a, std::int32_t b) {
		return a + b;
	}

	void on_rpc_inspect_ok(const services::RpcInspectResult&) {
		g_cap.got_ok = true;
	}
#endif

#if LICOM_ENABLE_PARAM
	void on_param_inspect_ok(const services::ParamInspectResult&) {
		g_cap.got_ok = true;
	}
#endif

#if LICOM_ENABLE_DIAG
	void on_diag_status_ok(const services::DiagStatus&) {
		g_cap.got_ok = true;
	}

	void on_diag_reset_cb(void*) {
		++g_diag_reset_calls;
	}
#endif

#if LICOM_ENABLE_OTA
	void on_ota_begin_ok(const services::OtaBeginResult&) {
		g_cap.got_ok = true;
	}
#endif

	class NodePermissions : public ::testing::Test {
	protected:
		const NodeId server_id{ 2u };
		const NodeId client_id{ 1u };

		SimClock clk{ 1000u };
		SimRandom rng{ 42u };
		SimNetwork net{ &clk, &rng };
		SimStorage st_cli;
		SimStorage st_srv;
#if LICOM_ENABLE_OTA
		SimOtaStorage ota_storage;
#endif

		void SetUp() override {
			g_cap.reset();
			g_msg_calls = 0u;
			g_diag_reset_calls = 0u;
			g_param_val = 7;
		}

		static NodeConfig make_sec_cfg(NodeId id) {
			NodeConfig cfg = make_quiet_cfg(id);
			cfg.capabilities.sreq = SecurityPolicy::Confidentiality;
			cfg.capabilities.spref = SecuritySuite::aes128_gcm_aead();
			cfg.capabilities.suite_mask = kMaskAesGcm;
			cfg.capabilities.services = Service::Time | Service::Rpc | Service::Param |
			                            Service::Diag | Service::Ota | Service::Lease;
			return cfg;
		}

		template <std::uint32_t P1, std::uint32_t P2>
		static void setup_keys2(StaticKeyStore& cli_keys, StaticKeyStore& srv_keys) {
			constexpr auto m1 = make_meta(KeyPermissions{ P1 });
			constexpr auto m2 = make_meta(KeyPermissions{ P2 });
			LICOM_DEFINE_KEYS(cli_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2));
			LICOM_DEFINE_KEYS(srv_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2));
		}

		template <std::uint32_t P1, std::uint32_t P2, std::uint32_t P3>
		static void setup_keys3(StaticKeyStore& cli_keys, StaticKeyStore& srv_keys) {
			constexpr auto m1 = make_meta(KeyPermissions{ P1 });
			constexpr auto m2 = make_meta(KeyPermissions{ P2 });
			constexpr auto m3 = make_meta(KeyPermissions{ P3 });
			LICOM_DEFINE_KEYS(cli_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2),
			                  LICOM_DEFINE_KEY(kKeyId3, kKey3, m3));
			LICOM_DEFINE_KEYS(srv_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2),
			                  LICOM_DEFINE_KEY(kKeyId3, kKey3, m3));
		}

		template <std::uint32_t P1, std::uint32_t P2, std::uint32_t P3, std::uint32_t P4>
		static void setup_keys4(StaticKeyStore& cli_keys, StaticKeyStore& srv_keys) {
			constexpr auto m1 = make_meta(KeyPermissions{ P1 });
			constexpr auto m2 = make_meta(KeyPermissions{ P2 });
			constexpr auto m3 = make_meta(KeyPermissions{ P3 });
			constexpr auto m4 = make_meta(KeyPermissions{ P4 });
			LICOM_DEFINE_KEYS(cli_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2),
			                  LICOM_DEFINE_KEY(kKeyId3, kKey3, m3),
			                  LICOM_DEFINE_KEY(kKeyId4, kKey4, m4));
			LICOM_DEFINE_KEYS(srv_keys, LICOM_DEFINE_KEY(kKeyId1, kKey1, m1),
			                  LICOM_DEFINE_KEY(kKeyId2, kKey2, m2),
			                  LICOM_DEFINE_KEY(kKeyId3, kKey3, m3),
			                  LICOM_DEFINE_KEY(kKeyId4, kKey4, m4));
		}

		void exchange_adv(licom::Node& cli, licom::Node& srv) {
			ASSERT_EQ(srv.advertise(60u), Status::Ok);
			ASSERT_EQ(cli.advertise(60u), Status::Ok);
			ASSERT_EQ(srv.poll(), Status::Ok);
			ASSERT_EQ(cli.poll(), Status::Ok);
		}

		void pump(licom::Node& cli, licom::Node& srv, std::uint32_t ticks = 4u) {
			for (std::uint32_t i = 0u; i < ticks; ++i) {
				ASSERT_EQ(srv.poll(), Status::Ok);
				ASSERT_EQ(cli.poll(), Status::Ok);
				srv.tick();
				cli.tick();
				clk.advance_ms(10u);
			}
		}

		void expect_unauthorized() {
			EXPECT_FALSE(g_cap.got_ok);
			EXPECT_FALSE(g_cap.got_app_err);
			EXPECT_TRUE(g_cap.got_net_err);
			EXPECT_EQ(g_cap.fail_reason, NackReason::unauthorized());
		}

		void expect_ok() {
			EXPECT_TRUE(g_cap.got_ok);
			EXPECT_FALSE(g_cap.got_app_err);
			EXPECT_FALSE(g_cap.got_net_err);
		}
	};

	inline constexpr auto kAppBit0 = LICOM_MAKE_APP_PERM(0);
	inline constexpr auto kAppBit1 = LICOM_MAKE_APP_PERM(1);
	inline constexpr auto kAppBit15 = LICOM_MAKE_APP_PERM(15);
	inline constexpr auto kAppCombo = kAppBit0 | kAppBit1;

} // namespace

TEST_F(NodePermissions, MessageRejectAndAcceptViaKeyOverride) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::None.raw(), perms::Message.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr));
	exchange_adv(cli, srv);

	const std::array<std::uint8_t, 3u> body{ 0xAAu, 0xBBu, 0xCCu };

	g_cap.reset();
	RequestOptions opts_deny{};
	opts_deny.key_id = kKeyId1;
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), as_bytes(body), &on_raw_response, &on_net_err,
	                      opts_deny),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_msg_calls, 0u);

	g_cap.reset();
	RequestOptions opts_allow{};
	opts_allow.key_id = kKeyId2;
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), as_bytes(body), &on_raw_response, &on_net_err,
	                      opts_allow),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, UnknownEndpointReturnsNotFoundBeforeAuth) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::None.raw(), perms::Message.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr));
	exchange_adv(cli, srv);

	RequestOptions opts{};
	opts.key_id = kKeyId1;
	ASSERT_EQ(cli.request(server_id, EndpointId(99u), Bytes{}, &on_raw_response, &on_net_err, opts),
	          Status::Ok);
	pump(cli, srv);

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
}

TEST_F(NodePermissions, RpcAndIntrospectAreOrthogonal) {
	REQUIRE_CONFIG(LICOM_ENABLE_RPC);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys3<perms::None.raw(), perms::Rpc.raw(), perms::RpcIntrospect.raw()>(keys_cli,
	                                                                             keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_RPC_ENDPOINTS(srv, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));
	exchange_adv(cli, srv);

	RequestOptions opts_none{};
	opts_none.key_id = kKeyId1;
	RequestOptions opts_rpc{};
	opts_rpc.key_id = kKeyId2;
	RequestOptions opts_intro{};
	opts_intro.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_none, std::int32_t{ 2 }, std::int32_t{ 3 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		(cli.rpc_inspect_opts<on_rpc_inspect_ok, on_app_err, on_net_err>(server_id, opts_none)),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_rpc, std::int32_t{ 2 }, std::int32_t{ 3 })),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_cap.i32, 5);

	g_cap.reset();
	ASSERT_EQ(
		(cli.rpc_inspect_opts<on_rpc_inspect_ok, on_app_err, on_net_err>(server_id, opts_rpc)),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		(cli.rpc_inspect_opts<on_rpc_inspect_ok, on_app_err, on_net_err>(server_id, opts_intro)),
		Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_intro, std::int32_t{ 4 }, std::int32_t{ 5 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
}

TEST_F(NodePermissions, ParamReadWriteIntrospectAreOrthogonal) {
	REQUIRE_CONFIG(LICOM_ENABLE_PARAM);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys4<perms::None.raw(), perms::ParamRead.raw(), perms::ParamWrite.raw(),
	            perms::ParamIntrospect.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_PARAM_ENDPOINTS(srv, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_param_val));
	exchange_adv(cli, srv);

	RequestOptions opts_none{};
	opts_none.key_id = kKeyId1;
	RequestOptions opts_read{};
	opts_read.key_id = kKeyId2;
	RequestOptions opts_write{};
	opts_write.key_id = kKeyId3;
	RequestOptions opts_intro{};
	opts_intro.key_id = kKeyId4;

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_none)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_none, std::int32_t{ 10 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_param_val, 7);

	g_cap.reset();
	ASSERT_EQ(
		(cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(server_id, opts_none)),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_read)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_cap.i32, 7);

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_read, std::int32_t{ 20 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_param_val, 7);

	g_cap.reset();
	ASSERT_EQ(
		(cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(server_id, opts_read)),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_write, std::int32_t{ 99 })),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_param_val, 99);

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_write)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(server_id,
	                                                                               opts_write)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(server_id,
	                                                                               opts_intro)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_intro)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_intro, std::int32_t{ 123 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_param_val, 99);
}

TEST_F(NodePermissions, DiagAndDiagResetAreOrthogonal) {
	REQUIRE_CONFIG(LICOM_ENABLE_DIAG);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys3<perms::None.raw(), perms::Diag.raw(), perms::DiagReset.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	NodeConfig srv_cfg = make_sec_cfg(server_id);
	srv_cfg.diag.firmware_version = 0x00010000u;
	srv_cfg.diag.reset_cb = &on_diag_reset_cb;

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(srv_cfg), Status::Ok);
	exchange_adv(cli, srv);

	RequestOptions opts_none{};
	opts_none.key_id = kKeyId1;
	RequestOptions opts_diag{};
	opts_diag.key_id = kKeyId2;
	RequestOptions opts_reset{};
	opts_reset.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ((cli.diag_status<on_diag_status_ok, on_app_err, on_net_err>(server_id, opts_none)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.diag_reset<on_void_ok, on_app_err, on_net_err>(server_id, opts_none)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_diag_reset_calls, 0u);

	g_cap.reset();
	ASSERT_EQ((cli.diag_status<on_diag_status_ok, on_app_err, on_net_err>(server_id, opts_diag)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ((cli.diag_reset<on_void_ok, on_app_err, on_net_err>(server_id, opts_diag)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_diag_reset_calls, 0u);

	g_cap.reset();
	ASSERT_EQ((cli.diag_reset<on_void_ok, on_app_err, on_net_err>(server_id, opts_reset)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_diag_reset_calls, 1u);

	g_cap.reset();
	ASSERT_EQ((cli.diag_status<on_diag_status_ok, on_app_err, on_net_err>(server_id, opts_reset)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
}

TEST_F(NodePermissions, OtaRejectAndAccept) {
	REQUIRE_CONFIG(LICOM_ENABLE_OTA);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::None.raw(), perms::Ota.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	NodeConfig srv_cfg = make_sec_cfg(server_id);
	srv_cfg.ota.storage = &ota_storage;

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(srv_cfg), Status::Ok);
	exchange_adv(cli, srv);

	const std::array<std::uint8_t, 4u> digest{ 0x01u, 0x02u, 0x03u, 0x04u };
	RequestOptions opts_deny{};
	opts_deny.key_id = kKeyId1;
	RequestOptions opts_allow{};
	opts_allow.key_id = kKeyId2;

	g_cap.reset();
	ASSERT_EQ((cli.ota_begin<on_ota_begin_ok, on_app_err, on_net_err>(server_id, 64u, 64u, 1u,
	                                                                  as_bytes(digest), opts_deny)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_FALSE(ota_storage.in_use);

	g_cap.reset();
	ASSERT_EQ((cli.ota_begin<on_ota_begin_ok, on_app_err, on_net_err>(
				  server_id, 64u, 64u, 1u, as_bytes(digest), opts_allow)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_TRUE(ota_storage.in_use);
}

TEST_F(NodePermissions, SubscribeRejectAndAccept) {
	REQUIRE_CONFIG(LICOM_ENABLE_SUBSCRIBER_TRACKING);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::None.raw(), perms::Subscribe.raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	const TopicId topic(42u);
	ASSERT_EQ(srv.register_served_topic(topic), Status::Ok);
	exchange_adv(cli, srv);

	ControlOptions ctrl_deny{};
	ctrl_deny.key_id = kKeyId1;
	ASSERT_EQ(cli.subscribe(topic, ctrl_deny), Status::Ok);
	pump(cli, srv);
	EXPECT_EQ(srv.state().subscribers.subscriber_count(topic), 0u);

	ControlOptions ctrl_allow{};
	ctrl_allow.key_id = kKeyId2;
	ASSERT_EQ(cli.subscribe(topic, ctrl_allow), Status::Ok);
	pump(cli, srv);
	EXPECT_EQ(srv.state().subscribers.subscriber_count(topic), 1u);
}

TEST_F(NodePermissions, MessageUserPermSingleBit) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys3<perms::Message.raw(), (perms::Message | kAppBit1).raw(),
	            (perms::Message | kAppBit0).raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv,
	                               LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr, kAppBit0));
	exchange_adv(cli, srv);

	const std::array<std::uint8_t, 2u> body{ 0xAAu, 0xBBu };
	RequestOptions opts_no_app{};
	opts_no_app.key_id = kKeyId1;
	RequestOptions opts_wrong_app{};
	opts_wrong_app.key_id = kKeyId2;
	RequestOptions opts_match{};
	opts_match.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), as_bytes(body), &on_raw_response, &on_net_err,
	                      opts_no_app),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_msg_calls, 0u);

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), as_bytes(body), &on_raw_response, &on_net_err,
	                      opts_wrong_app),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_msg_calls, 0u);

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), as_bytes(body), &on_raw_response, &on_net_err,
	                      opts_match),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, MessageUserPermMultiBitRequiresAll) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys4<(perms::Message | kAppBit0).raw(),
	            (perms::Message | kAppBit1).raw(),
	            (perms::Message | kAppCombo).raw(),
	            (perms::Message | kAppCombo | kAppBit15)
	                .raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr, kAppCombo));
	exchange_adv(cli, srv);

	RequestOptions opts_bit0{};
	opts_bit0.key_id = kKeyId1;
	RequestOptions opts_bit1{};
	opts_bit1.key_id = kKeyId2;
	RequestOptions opts_exact{};
	opts_exact.key_id = kKeyId3;
	RequestOptions opts_superset{};
	opts_superset.key_id = kKeyId4;

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_bit0),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_bit1),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_exact),
		Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err,
	                      opts_superset),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 2u);
}

TEST_F(NodePermissions, MessageUserPermHighBitBoundary) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<(perms::Message | kAppBit0).raw(),
	            (perms::Message | kAppBit15).raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr, kAppBit15));
	exchange_adv(cli, srv);

	RequestOptions opts_low{};
	opts_low.key_id = kKeyId1;
	RequestOptions opts_high{};
	opts_high.key_id = kKeyId2;

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_low),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_high),
		Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, MessageUserPermAndBuiltinDisjoint) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	// Key 1: app bits only (no Message)
	// Key 2: Message only (no app bits)
	// Key 3: Message + app bit
	setup_keys3<(kAppBit0).raw(), (perms::Message).raw(),
	            (perms::Message | kAppBit0).raw()>(keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr, kAppBit0));
	exchange_adv(cli, srv);

	RequestOptions opts_app_only{};
	opts_app_only.key_id = kKeyId1;
	RequestOptions opts_builtin_only{};
	opts_builtin_only.key_id = kKeyId2;
	RequestOptions opts_both{};
	opts_both.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err,
	                      opts_app_only),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err,
	                      opts_builtin_only),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_both),
		Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, MessageSlowEndpointEnforcesUserPerm) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::Message.raw(), (perms::Message | kAppBit1).raw()>(
		keys_cli,
	                                                                               keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(
		srv, LICOM_DEFINE_MESSAGE_ENDPOINT_SLOW(1u, msg_echo, nullptr, kAppBit1));
	exchange_adv(cli, srv);

	RequestOptions opts_deny{};
	opts_deny.key_id = kKeyId1;
	RequestOptions opts_allow{};
	opts_allow.key_id = kKeyId2;

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_deny),
		Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_msg_calls, 0u);

	g_cap.reset();
	ASSERT_EQ(
		cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err, opts_allow),
		Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, RpcUserPermAndBuiltinInteraction) {
	REQUIRE_CONFIG(LICOM_ENABLE_RPC);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys3<perms::Rpc.raw(), kAppCombo.raw(), (perms::Rpc | kAppCombo).raw()>(keys_cli,
	                                                                               keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_RPC_ENDPOINTS(srv, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add, kAppCombo));
	exchange_adv(cli, srv);

	RequestOptions opts_rpc_only{};
	opts_rpc_only.key_id = kKeyId1;
	RequestOptions opts_app_only{};
	opts_app_only.key_id = kKeyId2;
	RequestOptions opts_both{};
	opts_both.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_rpc_only, std::int32_t{ 2 }, std::int32_t{ 3 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_app_only, std::int32_t{ 2 }, std::int32_t{ 3 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.rpc_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_both, std::int32_t{ 4 }, std::int32_t{ 6 })),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_cap.i32, 10);
}

TEST_F(NodePermissions, RpcUserPermIntrospectUnaffected) {
	REQUIRE_CONFIG(LICOM_ENABLE_RPC);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::RpcIntrospect.raw(), (perms::RpcIntrospect | kAppBit0).raw()>(
		keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_RPC_ENDPOINTS(srv, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add, kAppBit0));
	exchange_adv(cli, srv);

	RequestOptions opts_intro_only{};
	opts_intro_only.key_id = kKeyId1;
	RequestOptions opts_intro_and_app{};
	opts_intro_and_app.key_id = kKeyId2;

	g_cap.reset();
	ASSERT_EQ((cli.rpc_inspect_opts<on_rpc_inspect_ok, on_app_err, on_net_err>(server_id,
	                                                                           opts_intro_only)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ((cli.rpc_inspect_opts<on_rpc_inspect_ok, on_app_err, on_net_err>(server_id,
	                                                                           opts_intro_and_app)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
}

TEST_F(NodePermissions, ParamUserPermReadWriteInteraction) {
	REQUIRE_CONFIG(LICOM_ENABLE_PARAM);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys3<(perms::ParamRead | perms::ParamWrite).raw(),
	            (perms::ParamRead | kAppBit0).raw(),
	            (perms::ParamRead | perms::ParamWrite | kAppBit0).raw()>(keys_cli,
	                                                                                     keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_PARAM_ENDPOINTS(srv, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_param_val, kAppBit0));
	exchange_adv(cli, srv);

	RequestOptions opts_no_app{};
	opts_no_app.key_id = kKeyId1;
	RequestOptions opts_read_app{};
	opts_read_app.key_id = kKeyId2;
	RequestOptions opts_rw_app{};
	opts_rw_app.key_id = kKeyId3;

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_no_app)),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_no_app, std::int32_t{ 55 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_param_val, 7);

	g_cap.reset();
	ASSERT_EQ((cli.param_read_opts<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  opts_read_app)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_cap.i32, 7);

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_read_app, std::int32_t{ 55 })),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_param_val, 7);

	g_cap.reset();
	ASSERT_EQ((cli.param_write_opts<on_i32_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts_rw_app, std::int32_t{ 55 })),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_param_val, 55);
}

TEST_F(NodePermissions, ParamUserPermIntrospectUnaffected) {
	REQUIRE_CONFIG(LICOM_ENABLE_PARAM);
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<perms::ParamIntrospect.raw(),
	            (perms::ParamIntrospect | kAppBit0).raw()>(
		keys_cli, keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_PARAM_ENDPOINTS(srv, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_param_val, kAppBit0));
	exchange_adv(cli, srv);

	RequestOptions opts_intro_only{};
	opts_intro_only.key_id = kKeyId1;
	RequestOptions opts_intro_and_app{};
	opts_intro_and_app.key_id = kKeyId2;

	g_cap.reset();
	ASSERT_EQ((cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(
				  server_id, opts_intro_only)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();

	g_cap.reset();
	ASSERT_EQ((cli.param_inspect_opts<on_param_inspect_ok, on_app_err, on_net_err>(
				  server_id, opts_intro_and_app)),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
}

TEST_F(NodePermissions, UnauthenticatedFrameAgainstUserPerm) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	licom::Node cli(tr_cli, clk, st_cli, rng);
	licom::Node srv(tr_srv, clk, st_srv, rng);

	NodeConfig open_cli = make_quiet_cfg(client_id);
	NodeConfig open_srv = make_quiet_cfg(server_id);
	open_cli.capabilities.sreq = SecurityPolicy::None;
	open_srv.capabilities.sreq = SecurityPolicy::None;

	ASSERT_EQ(cli.init(open_cli), Status::Ok);
	ASSERT_EQ(srv.init(open_srv), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo),
		LICOM_DEFINE_MESSAGE_ENDPOINT(2u, msg_echo, nullptr, kAppBit0));
	exchange_adv(cli, srv);

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(1u), Bytes{}, &on_raw_response, &on_net_err),
	          Status::Ok);
	pump(cli, srv);
	expect_ok();
	EXPECT_EQ(g_msg_calls, 1u);

	g_cap.reset();
	ASSERT_EQ(cli.request(server_id, EndpointId(2u), Bytes{}, &on_raw_response, &on_net_err),
	          Status::Ok);
	pump(cli, srv);
	expect_unauthorized();
	EXPECT_EQ(g_msg_calls, 1u);
}

TEST_F(NodePermissions, UnknownEndpointWithUserPermKeyReturnsNotFound) {
	auto& tr_cli = net.add_node(SimNetwork::make_addr(1u));
	auto& tr_srv = net.add_node(SimNetwork::make_addr(2u));

	StaticKeyStore keys_cli;
	StaticKeyStore keys_srv;
	setup_keys2<kAppBit0.raw(),
	            (perms::Message | kAppBit0).raw()>(keys_cli,
	                                                                             keys_srv);
	BackendHolder bh_cli(keys_cli);
	BackendHolder bh_srv(keys_srv);

	licom::Node cli(tr_cli, clk, st_cli, rng, &bh_cli.backend, &keys_cli);
	licom::Node srv(tr_srv, clk, st_srv, rng, &bh_srv.backend, &keys_srv);

	ASSERT_EQ(cli.init(make_sec_cfg(client_id)), Status::Ok);
	ASSERT_EQ(srv.init(make_sec_cfg(server_id)), Status::Ok);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(srv, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, msg_echo, nullptr, kAppBit0));
	exchange_adv(cli, srv);

	RequestOptions opts{};
	opts.key_id = kKeyId1;
	ASSERT_EQ(cli.request(server_id, EndpointId(99u), Bytes{}, &on_raw_response, &on_net_err, opts),
	          Status::Ok);
	pump(cli, srv);

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
}

#endif
