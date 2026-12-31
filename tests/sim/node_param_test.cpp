#include <gtest/gtest.h>

#if LICOM_ENABLE_PARAM

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/param.hpp"
#include "licom/services/param_client.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD
#include "licom/security/key_store.hpp"
#if defined(LICOM_TEST_WITH_MBEDTLS) && LICOM_TEST_WITH_MBEDTLS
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

	// ---- Server parameters & validators ----

	std::int32_t g_robots = 5;
	std::int32_t g_nv_mode = 1;
	std::int32_t g_ro_version = 42;
	std::int32_t g_ro_nv_serial = 1337;
	std::string_view g_label = "alpha";
	std::array<std::int32_t, 2u> g_pair{ 10, 20 };

	bool verify_positive(std::int32_t v) {
		return v > 0 && v <= 100;
	}

	std::string_view verify_mode_msg(std::int32_t v) {
		if (v < 0) {
			return "mode must be >= 0";
		}
		if (v > 3) {
			return "mode must be <= 3";
		}
		return {};
	}

	// ---- Introspection capture ----

	struct ParamInspectEntry {
		EndpointId endpoint_id{};
		std::string name{};
		std::vector<std::uint8_t> type_spec{};
		bool read_only = false;
		bool non_volatile = false;
	};

	struct ParamInspectCapture {
		bool got_ok = false;
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		std::vector<ParamInspectEntry> entries;

		void reset() {
			*this = ParamInspectCapture{};
		}
	};

	ParamInspectCapture g_insp;

	void on_inspect_ok(const services::ParamInspectResult& res) {
		g_insp.got_ok = true;
		g_insp.total = res.total;
		g_insp.count = res.count;
		g_insp.entries.clear();
		for (std::size_t i = 0u; i < res.entries.size(); ++i) {
			const auto& e = res.entries[i];
			ParamInspectEntry copy{};
			copy.endpoint_id = e.endpoint_id;
			copy.name.assign(e.name.data(), e.name.size());
			copy.type_spec.assign(e.type_spec.begin(), e.type_spec.end());
			copy.read_only = e.read_only;
			copy.non_volatile = e.non_volatile;
			g_insp.entries.push_back(std::move(copy));
		}
	}

	void on_inspect_ok_ctx(const services::ParamInspectResult& res, const ResponseRxContext& ctx) {
		on_inspect_ok(res);
		g_insp.peer = ctx.sender;
		g_insp.srv = ctx.srv;
		g_insp.tx_id = ctx.tx_id;
	}

	// ---- Client PARAM capture ----

	struct ParamCapture {
		bool got_ok = false;
		bool got_app_err = false;
		bool got_net_err = false;

		std::int32_t i32_val = 0;
		std::string str_val{};

		ResponseStatus status{};
		NackReason fail_reason{};
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		std::vector<std::uint8_t> err_payload;

		void reset() {
			*this = ParamCapture{};
		}
	};

	ParamCapture g_cap;

	struct ConcurrentCapture {
		bool got_read_robots = false;
		bool got_read_ro = false;
		bool got_write_mode = false;
		std::int32_t robots = 0;
		std::int32_t ro_val = 0;
		std::int32_t mode = 0;
		TransactionId tx_robots{};
		TransactionId tx_ro{};
		TransactionId tx_mode{};

		void reset() {
			*this = ConcurrentCapture{};
		}
	};

	ConcurrentCapture g_conc;

	void on_i32_ok(std::int32_t val) {
		g_cap.got_ok = true;
		g_cap.i32_val = val;
	}

	void on_i32_ok_ctx(std::int32_t val, const ResponseRxContext& ctx) {
		g_cap.got_ok = true;
		g_cap.i32_val = val;
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_str_ok(std::string_view val) {
		g_cap.got_ok = true;
		g_cap.str_val.assign(val.data(), val.size());
	}

	void on_app_err(ResponseStatus status, Bytes payload) {
		g_cap.got_app_err = true;
		g_cap.status = status;
		g_cap.err_payload.assign(payload.begin(), payload.end());
	}

	void on_app_err_ctx(ResponseStatus status, Bytes payload, const ResponseRxContext& ctx) {
		g_cap.got_app_err = true;
		g_cap.status = status;
		g_cap.err_payload.assign(payload.begin(), payload.end());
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

	void on_conc_robots_ok(std::int32_t v, const ResponseRxContext& ctx) {
		g_conc.got_read_robots = true;
		g_conc.robots = v;
		g_conc.tx_robots = ctx.tx_id;
	}

	void on_conc_ro_ok(std::int32_t v, const ResponseRxContext& ctx) {
		g_conc.got_read_ro = true;
		g_conc.ro_val = v;
		g_conc.tx_ro = ctx.tx_id;
	}

	void on_conc_mode_ok(std::int32_t v, const ResponseRxContext& ctx) {
		g_conc.got_write_mode = true;
		g_conc.mode = v;
		g_conc.tx_mode = ctx.tx_id;
	}

	class NodeParam : public ::testing::Test {
	protected:
		const NodeId server_id{ 10u };
		const NodeId client_id{ 20u };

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

		void SetUp() override {
			g_cap.reset();
			g_insp.reset();
			g_conc.reset();
			g_robots = 5;
			g_nv_mode = 1;
			g_ro_version = 42;
			g_ro_nv_serial = 1337;
			g_label = "alpha";
			g_pair = { 10, 20 };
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

		void poll_both() {
			ASSERT_EQ(server.poll(), Status::Ok);
			ASSERT_EQ(client.poll(), Status::Ok);
		}

		void expect_idle() {
			EXPECT_EQ(client.state().requests.size(), 0u);
			EXPECT_EQ(client.state().inflight.size(), 0u);
		}
	};

	struct ArrayCapture {
		bool got_ok = false;
		std::vector<std::int32_t> vals;
		void reset() {
			*this = ArrayCapture{};
		}
	};
	ArrayCapture g_arr_cap;

	void on_arr_ok(simpleargs::ArrayView view) {
		g_arr_cap.got_ok = true;
		g_arr_cap.vals.clear();
		for (std::uint16_t i = 0u; i < view.size(); ++i) {
			std::int32_t v = 0;
			if (view.get<std::int32_t>(i, v) == Status::Ok) {
				g_arr_cap.vals.push_back(v);
			}
		}
	}

} // namespace

// ---- Happy paths ----

TEST_F(NodeParam, ReadInt32RoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_read<on_i32_ok>(server_id, EndpointId(1u))), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.i32_val, 5);
	expect_idle();
}

TEST_F(NodeParam, WriteInt32UpdatesValueAndReturnsEffective) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_write<on_i32_ok>(server_id, EndpointId(1u), std::int32_t{ 17 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.i32_val, 17);
	EXPECT_EQ(g_robots, 17);
	expect_idle();
}

TEST_F(NodeParam, ReadStringRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(2u, g_label));

	ASSERT_EQ((client.param_read<on_str_ok>(server_id, EndpointId(2u))), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.str_val, "alpha");
	expect_idle();
}

TEST_F(NodeParam, NonVolatileReadWriteRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT_NV(3u, g_nv_mode));

	ASSERT_EQ((client.param_write<on_i32_ok>(server_id, EndpointId(3u), std::int32_t{ 2 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 2);
	EXPECT_EQ(g_nv_mode, 2);
	expect_idle();
}

TEST_F(NodeParam, ArrayReadWriteReadBackAndRejectWrongLength) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(6u, g_pair));

	// 1. Read initial [10, 20]
	g_arr_cap.reset();
	ASSERT_EQ((client.param_read<on_arr_ok, on_app_err>(server_id, EndpointId(6u))),
	          Status::Ok);
	poll_both();
	ASSERT_TRUE(g_arr_cap.got_ok);
	ASSERT_EQ(g_arr_cap.vals.size(), 2u);
	EXPECT_EQ(g_arr_cap.vals[0], 10);
	EXPECT_EQ(g_arr_cap.vals[1], 20);

	// 2. Write [99, 100] and check effective reply
	g_arr_cap.reset();
	const std::array<std::int32_t, 2u> next{ 99, 100 };
	ASSERT_EQ((client.param_write<on_arr_ok, on_app_err>(
				  server_id, EndpointId(6u),
				  helpers::Span<const std::int32_t>(next.data(), next.size()))),
	          Status::Ok);
	poll_both();
	ASSERT_TRUE(g_arr_cap.got_ok);
	ASSERT_EQ(g_arr_cap.vals.size(), 2u);
	EXPECT_EQ(g_arr_cap.vals[0], 99);
	EXPECT_EQ(g_arr_cap.vals[1], 100);
	EXPECT_EQ(g_pair[0], 99);
	EXPECT_EQ(g_pair[1], 100);

	// 3. Reject wrong array length (3 elements into std::array<int32_t, 2>)
	g_cap.reset();
	g_arr_cap.reset();
	const std::array<std::int32_t, 3u> bad_len{ 1, 2, 3 };
	ASSERT_EQ((client.param_write<on_arr_ok, on_app_err>(
				  server_id, EndpointId(6u),
				  helpers::Span<const std::int32_t>(bad_len.data(), bad_len.size()))),
	          Status::Ok);
	poll_both();
	EXPECT_FALSE(g_arr_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());

	// 4. Read back from client to confirm [99, 100] stayed intact
	g_arr_cap.reset();
	ASSERT_EQ((client.param_read<on_arr_ok, on_app_err>(server_id, EndpointId(6u))),
	          Status::Ok);
	poll_both();
	ASSERT_TRUE(g_arr_cap.got_ok);
	ASSERT_EQ(g_arr_cap.vals.size(), 2u);
	EXPECT_EQ(g_arr_cap.vals[0], 99);
	EXPECT_EQ(g_arr_cap.vals[1], 100);
	expect_idle();
}

TEST_F(NodeParam, EndToEndInspectUpdateVerifyAndReadBack) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server,
	                             LICOM_DEFINE_PARAM_ENDPOINT_V(1u, g_robots, verify_positive),
	                             LICOM_DEFINE_PARAM_ENDPOINT_NV_V(3u, g_nv_mode, verify_mode_msg),
	                             LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version),
	                             LICOM_DEFINE_PARAM_ENDPOINT(6u, g_pair));

	// Discover all params via 0xFFFF
	ASSERT_EQ((client.param_inspect<on_inspect_ok>(server_id)), Status::Ok);
	poll_both();
	ASSERT_TRUE(g_insp.got_ok);
	ASSERT_EQ(g_insp.total, 4u);
	ASSERT_EQ(g_insp.count, 4u);

	// Update g_robots validly, then try an invalid write, then read back
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(1u),
	                                                          std::int32_t{ 55 })),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 55);

	g_cap.reset();
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(1u),
	                                                          std::int32_t{ 999 })),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());

	g_cap.reset();
	ASSERT_EQ((client.param_read<on_i32_ok, on_app_err>(server_id, EndpointId(1u))),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 55);

	// Attempt write to read-only param, then read back unchanged
	g_cap.reset();
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(4u),
	                                                          std::int32_t{ 0 })),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());

	g_cap.reset();
	ASSERT_EQ((client.param_read<on_i32_ok, on_app_err>(server_id, EndpointId(4u))),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 42);
	expect_idle();
}

TEST_F(NodeParam, BoolVerifierAcceptsValidAndRejectsInvalid) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server,
	                             LICOM_DEFINE_PARAM_ENDPOINT_V(1u, g_robots, verify_positive));

	// Valid write
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(1u),
	                                                          std::int32_t{ 25 })),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 25);
	EXPECT_EQ(g_robots, 25);

	// Invalid write leaves parameter unchanged
	g_cap.reset();
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(1u),
	                                                          std::int32_t{ 0 })),
	          Status::Ok);
	poll_both();
	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	EXPECT_EQ(g_robots, 25);
	expect_idle();
}

TEST_F(NodeParam, StringViewVerifierReturnsErrorMessageOnReject) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server,
	                             LICOM_DEFINE_PARAM_ENDPOINT_NV_V(3u, g_nv_mode, verify_mode_msg));

	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err_ctx>(server_id, EndpointId(3u),
	                                                              std::int32_t{ 99 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::parameters());
	EXPECT_EQ(g_nv_mode, 1);

	simpleargs::ArgsReader r(Bytes(g_cap.err_payload.data(), g_cap.err_payload.size()));
	std::string_view msg{};
	ASSERT_EQ(r.read_str(msg), Status::Ok);
	EXPECT_EQ(msg, "mode must be <= 3");
	expect_idle();
}

TEST_F(NodeParam, ReadOnlyAllowsReadAndRejectsWriteWithUnauthorized) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version));

	ASSERT_EQ((client.param_read<on_i32_ok, on_app_err>(server_id, EndpointId(4u))),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_EQ(g_cap.i32_val, 42);

	g_cap.reset();
	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(4u),
	                                                          std::int32_t{ 99 })),
	          Status::Ok);
	poll_both();
	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	EXPECT_EQ(g_ro_version, 42);
	expect_idle();
}

TEST_F(NodeParam, WrongWriteTypeTriggersBadArgs) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err>(server_id, EndpointId(1u),
	                                                          std::string_view{ "oops" })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	EXPECT_EQ(g_robots, 5);
	expect_idle();
}

TEST_F(NodeParam, ReplyTypeMismatchTriggersAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(2u, g_label));

	ASSERT_EQ((client.param_read<on_i32_ok, on_app_err>(server_id, EndpointId(2u))),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	expect_idle();
}

TEST_F(NodeParam, AppErrorWithoutErrorHandlerIsIgnored) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version));

	ASSERT_EQ((client.param_write<on_i32_ok>(server_id, EndpointId(4u), std::int32_t{ 99 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeParam, UnknownEndpointTriggersTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_read<on_i32_ok, on_net_err>(server_id, EndpointId(99u))),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::parameters());
	expect_idle();
}

TEST_F(NodeParam, TimeoutTriggersTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect(300u));
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ(
		(client.param_read<on_i32_ok_ctx, on_app_err, on_net_err>(server_id, EndpointId(1u))),
		Status::Ok);

	clk.advance_ms(400u); // server never polled
	client.tick();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeParam, ThreeArgComboHappyPathWithContext) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_write<on_i32_ok_ctx, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), std::int32_t{ 42 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.i32_val, 42);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::parameters());
	expect_idle();
}

TEST_F(NodeParam, TwoArgAppErrOnlyIgnoresTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_read<on_i32_ok, on_app_err>(server_id, EndpointId(99u))),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeParam, TwoArgNetErrOnlyIgnoresAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version));

	ASSERT_EQ((client.param_write<on_i32_ok, on_net_err>(server_id, EndpointId(4u),
	                                                          std::int32_t{ 10 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeParam, ConcurrentInFlightParamsRouteToCorrectCallbacks) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots),
	                             LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version),
	                             LICOM_DEFINE_PARAM_ENDPOINT_NV(3u, g_nv_mode));

	ASSERT_EQ((client.param_read<on_conc_robots_ok>(server_id, EndpointId(1u))), Status::Ok);
	ASSERT_EQ((client.param_read<on_conc_ro_ok>(server_id, EndpointId(4u))), Status::Ok);
	ASSERT_EQ(
		(client.param_write<on_conc_mode_ok>(server_id, EndpointId(3u), std::int32_t{ 3 })),
		Status::Ok);

	for (int step = 0;
	     step < 50 && (!g_conc.got_read_robots || !g_conc.got_read_ro || !g_conc.got_write_mode);
	     ++step) {
		clk.advance_ms(10u);
		client.tick();
		server.tick();
		ASSERT_EQ(server.poll(), Status::Ok);
		ASSERT_EQ(client.poll(), Status::Ok);
	}

	EXPECT_TRUE(g_conc.got_read_robots);
	EXPECT_TRUE(g_conc.got_read_ro);
	EXPECT_TRUE(g_conc.got_write_mode);
	EXPECT_EQ(g_conc.robots, 5);
	EXPECT_EQ(g_conc.ro_val, 42);
	EXPECT_EQ(g_conc.mode, 3);
	EXPECT_EQ(g_nv_mode, 3);
	EXPECT_NE(g_conc.tx_robots, g_conc.tx_ro);
	EXPECT_NE(g_conc.tx_robots, g_conc.tx_mode);
	EXPECT_NE(g_conc.tx_ro, g_conc.tx_mode);
	expect_idle();
}

TEST_F(NodeParam, OversizedWriteFailsLocallyWithNoResources) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(2u, g_label));

	std::string huge(LICOM_MAX_MESSAGE + 32u, 'x');
	EXPECT_EQ((client.param_write<on_str_ok, on_app_err, on_net_err>(server_id, EndpointId(2u),
	                                                                      std::string_view(huge))),
	          Status::NoResources);
	expect_idle();
}

TEST_F(NodeParam, DroppedFirstRequestRetriesAndSucceeds) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u));
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	bool dropped_once = false;
	net.set_drop_predicate([&dropped_once](const SimPacket&) {
		if (!dropped_once) {
			dropped_once = true;
			return true;
		}
		return false;
	});

	ASSERT_EQ((client.param_write<on_i32_ok, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                      std::int32_t{ 88 })),
	          Status::Ok);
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
	EXPECT_EQ(g_cap.i32_val, 88);
	EXPECT_EQ(g_robots, 88);
	expect_idle();
}

// ---- Introspection (0xFFFF) ----

TEST_F(NodeParam, IntrospectEmpty) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS_EMPTY(server);

	ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_insp.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_insp.total, 0u);
	EXPECT_EQ(g_insp.count, 0u);
	EXPECT_TRUE(g_insp.entries.empty());
	expect_idle();
}

TEST_F(NodeParam, IntrospectMissingTableReturnsTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	server.set_param_endpoints({});

	ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_insp.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
	expect_idle();
}

TEST_F(NodeParam, IntrospectSingleEndpointWithContext) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_inspect<on_inspect_ok_ctx, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_insp.got_ok);
	EXPECT_EQ(g_insp.peer, server_id);
	EXPECT_EQ(g_insp.srv, ApplicationService::parameters());
	EXPECT_EQ(g_insp.total, 1u);
	EXPECT_EQ(g_insp.count, 1u);
	ASSERT_EQ(g_insp.entries.size(), 1u);

	const auto& e = g_insp.entries[0];
	EXPECT_EQ(e.endpoint_id, EndpointId(1u));
	EXPECT_EQ(e.name, "g_robots");
	ASSERT_EQ(e.type_spec.size(), 1u);
	EXPECT_EQ(e.type_spec[0], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_FALSE(e.read_only);
	EXPECT_FALSE(e.non_volatile);
	expect_idle();
}

TEST_F(NodeParam, IntrospectFlagsAndArraySpec) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT_NV(3u, g_nv_mode),
	                             LICOM_DEFINE_READONLY_PARAM_ENDPOINT(4u, g_ro_version),
	                             LICOM_DEFINE_READONLY_PARAM_ENDPOINT_NV(5u, g_ro_nv_serial),
	                             LICOM_DEFINE_PARAM_ENDPOINT(6u, g_pair));

	ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	ASSERT_TRUE(g_insp.got_ok);
	ASSERT_EQ(g_insp.total, 4u);
	ASSERT_EQ(g_insp.count, 4u);

	EXPECT_FALSE(g_insp.entries[0].read_only);
	EXPECT_TRUE(g_insp.entries[0].non_volatile);

	EXPECT_TRUE(g_insp.entries[1].read_only);
	EXPECT_FALSE(g_insp.entries[1].non_volatile);

	EXPECT_TRUE(g_insp.entries[2].read_only);
	EXPECT_TRUE(g_insp.entries[2].non_volatile);

	const auto& arr = g_insp.entries[3];
	EXPECT_EQ(arr.endpoint_id, EndpointId(6u));
	ASSERT_EQ(arr.type_spec.size(), 4u);
	EXPECT_EQ(arr.type_spec[0], simpleargs::Type::array().raw());
	EXPECT_EQ(arr.type_spec[1], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_EQ(arr.type_spec[2], 2u); // N_lo
	EXPECT_EQ(arr.type_spec[3], 0u); // N_hi
	expect_idle();
}

TEST_F(NodeParam, IntrospectOutOfRangeStartIndexReturnsEmptyPage) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(
				  server_id, /*start_index=*/5u)),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_insp.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_insp.total, 1u);
	EXPECT_EQ(g_insp.count, 0u);
	EXPECT_TRUE(g_insp.entries.empty());
	expect_idle();
}

TEST_F(NodeParam, IntrospectThirtyThreeUncappedAndPaginated) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_PARAM_ENDPOINTS(
		server, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(2u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(3u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(4u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(5u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(6u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(7u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(8u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(9u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(10u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(11u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(12u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(13u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(14u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(15u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(16u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(17u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(18u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(19u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(20u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(21u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(22u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(23u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(24u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(25u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(26u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(27u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(28u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(29u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(30u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(31u, g_robots),
		LICOM_DEFINE_PARAM_ENDPOINT(32u, g_robots), LICOM_DEFINE_PARAM_ENDPOINT(33u, g_robots));

	// Uncapped (max_entries = 0)
	ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();
	ASSERT_TRUE(g_insp.got_ok);
	EXPECT_EQ(g_insp.total, 33u);
	EXPECT_GT(g_insp.count, 0u);
	EXPECT_LE(g_insp.count, 33u);

	// Paginated with max_entries = 10
	std::uint16_t offset = 0u;
	std::uint16_t seen = 0u;
	std::uint16_t total = 33u;

	while (offset < total) {
		g_insp.reset();
		ASSERT_EQ((client.param_inspect<on_inspect_ok, on_app_err, on_net_err>(
					  server_id, offset, /*max_entries=*/10u)),
		          Status::Ok);
		poll_both();

		ASSERT_TRUE(g_insp.got_ok);
		EXPECT_EQ(g_insp.total, 33u);
		ASSERT_GT(g_insp.count, 0u);
		ASSERT_LE(g_insp.count, 10u);

		for (std::uint16_t i = 0u; i < g_insp.count; ++i) {
			EXPECT_EQ(g_insp.entries[i].endpoint_id,
			          EndpointId(static_cast<std::uint16_t>(offset + i + 1u)));
			EXPECT_EQ(g_insp.entries[i].name, "g_robots");
		}
		offset = static_cast<std::uint16_t>(offset + g_insp.count);
		seen = static_cast<std::uint16_t>(seen + g_insp.count);
		total = g_insp.total;
	}

	EXPECT_EQ(offset, 33u);
	EXPECT_EQ(seen, 33u);
	expect_idle();
}

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING &&          \
	LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
TEST_F(NodeParam, SecuredParamWriteOverAes128GcmRoundTrip) {
	constexpr std::array<std::uint8_t, 16u> kKey{
		0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
		0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 0x10u,
	};
	const auto mask = static_cast<std::uint16_t>(1u << SecuritySuite::aes128_gcm_aead().raw());

	security::StaticKeyStore keys_srv;
	security::StaticKeyStore keys_cli;
	LICOM_DEFINE_KEYS(keys_srv, LICOM_DEFINE_KEY(1u, kKey));
	LICOM_DEFINE_KEYS(keys_cli, LICOM_DEFINE_KEY(1u, kKey));

#if defined(LICOM_TEST_WITH_MBEDTLS) && LICOM_TEST_WITH_MBEDTLS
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
	LICOM_DEFINE_PARAM_ENDPOINTS(sec_srv, LICOM_DEFINE_PARAM_ENDPOINT(1u, g_robots));

	ASSERT_EQ(sec_srv.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_cli.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	RequestOptions opts{};
#if LICOM_ENABLE_TIMING
	opts.exec_deadline = Duration::milliseconds(100u);
	opts.delivery_deadline = Duration::milliseconds(50u);
#endif

	ASSERT_EQ((sec_cli.param_write_opts<on_i32_ok_ctx, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts, std::int32_t{ 77 })),
	          Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.i32_val, 77);
	EXPECT_EQ(g_robots, 77);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::parameters());
}
#endif // LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#endif // LICOM_ENABLE_PARAM
