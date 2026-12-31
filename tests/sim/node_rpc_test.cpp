#include <gtest/gtest.h>

#if LICOM_ENABLE_RPC

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/rpc.hpp"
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

	// ---- Server RPC endpoints ----

	std::int32_t rpc_add(std::int32_t a, std::int32_t b) {
		return a + b;
	}

	std::int32_t g_ping_count = 0;

	void rpc_ping() {
		++g_ping_count;
	}

	std::array<std::int32_t, 4u> g_merged_buf{};

	helpers::Span<const std::int32_t> rpc_merge_arrays(simpleargs::ArrayView a,
	                                                   simpleargs::ArrayView b) {
		std::size_t n = 0u;
		for (std::uint16_t i = 0u; i < a.size() && n < g_merged_buf.size(); ++i) {
			std::int32_t v = 0;
			if (a.get<std::int32_t>(i, v) == Status::Ok) {
				g_merged_buf[n++] = v;
			}
		}
		for (std::uint16_t i = 0u; i < b.size() && n < g_merged_buf.size(); ++i) {
			std::int32_t v = 0;
			if (b.get<std::int32_t>(i, v) == Status::Ok) {
				g_merged_buf[n++] = v;
			}
		}
		return helpers::Span<const std::int32_t>(g_merged_buf.data(), n);
	}

	std::tuple<std::int32_t, std::int32_t> rpc_divmod(std::int32_t a, std::int32_t b) {
		return { a / b, a % b };
	}

	Bytes rpc_echo_aux_ctx(const RequestRxContext& ctx) {
		if (const auto* aux = ctx.modifiers.get_modifier(types::ExtensionType::aux_data());
		    aux != nullptr) {
			return *aux;
		}
		return Bytes{};
	}

	std::int32_t rpc_add_slow(std::int32_t a, std::int32_t b) {
		return a + b;
	}

	Bytes rpc_echo_aux_slow_ctx(const RequestRxContext& ctx) {
		return rpc_echo_aux_ctx(ctx);
	}

	ResponseStatus raw_fail_with_payload(Bytes, helpers::Span<std::uint8_t> out,
	                                     std::size_t& out_len, const RequestRxContext&) {
		const std::array<std::uint8_t, 3u> msg{ 0xE1u, 0xE2u, 0xE3u };
		std::copy(msg.begin(), msg.end(), out.begin());
		out_len = msg.size();
		return ResponseStatus::error();
	}

	std::string_view rpc_return_str() {
		return "not an int";
	}

	// ---- Introspection capture ----

	struct InspectEntry {
		EndpointId endpoint_id{};
		std::string name{};
		std::uint8_t argc = 0u;
		std::vector<std::uint8_t> arg_specs{};
		std::uint8_t retc = 0u;
		std::vector<std::uint8_t> ret_specs{};
	};

	struct InspectCapture {
		bool got_ok = false;
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		std::vector<InspectEntry> entries;

		void reset() {
			*this = InspectCapture{};
		}
	};

	InspectCapture g_insp;

	void on_inspect_ok(const services::RpcInspectResult& res) {
		g_insp.got_ok = true;
		g_insp.total = res.total;
		g_insp.count = res.count;
		g_insp.entries.clear();
		for (std::size_t i = 0u; i < res.entries.size(); ++i) {
			const auto& e = res.entries[i];
			InspectEntry copy{};
			copy.endpoint_id = e.endpoint_id;
			copy.name.assign(e.name.data(), e.name.size());
			copy.argc = e.argc;
			copy.arg_specs.assign(e.arg_specs.begin(), e.arg_specs.end());
			copy.retc = e.retc;
			copy.ret_specs.assign(e.ret_specs.begin(), e.ret_specs.end());
			g_insp.entries.push_back(std::move(copy));
		}
	}

	void on_inspect_ok_ctx(const services::RpcInspectResult& res, const ResponseRxContext& ctx) {
		on_inspect_ok(res);
		g_insp.peer = ctx.sender;
		g_insp.srv = ctx.srv;
		g_insp.tx_id = ctx.tx_id;
	}

	// ---- Client RPC capture ----

	struct RpcCapture {
		bool got_ok = false;
		bool got_app_err = false;
		bool got_net_err = false;

		std::int32_t sum = 0;
		std::vector<std::int32_t> merged;
		std::int32_t quot = 0;
		std::int32_t rem = 0;
		std::vector<std::uint8_t> aux_reply;

		ResponseStatus status{};
		NackReason fail_reason{};
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		std::vector<std::uint8_t> err_payload;

		void reset() {
			*this = RpcCapture{};
		}
	};

	RpcCapture g_cap;

	// Separate capture slots for concurrent in-flight RPC tests.
	struct ConcurrentCapture {
		bool got_add = false;
		bool got_divmod = false;
		bool got_slow = false;
		std::int32_t add_val = 0;
		std::int32_t quot = 0;
		std::int32_t rem = 0;
		std::int32_t slow_val = 0;
		TransactionId add_tx{};
		TransactionId divmod_tx{};
		TransactionId slow_tx{};

		void reset() {
			*this = ConcurrentCapture{};
		}
	};

	ConcurrentCapture g_conc;

	void on_add_ok(std::int32_t result) {
		g_cap.got_ok = true;
		g_cap.sum = result;
	}

	void on_add_ok_ctx(std::int32_t result, const ResponseRxContext& ctx) {
		g_cap.got_ok = true;
		g_cap.sum = result;
		g_cap.peer = ctx.sender;
		g_cap.srv = ctx.srv;
		g_cap.tx_id = ctx.tx_id;
	}

	void on_ping_ok() {
		g_cap.got_ok = true;
	}

	void on_merge_ok(simpleargs::ArrayView arr) {
		g_cap.got_ok = true;
		g_cap.merged.clear();
		for (std::uint16_t i = 0u; i < arr.size(); ++i) {
			std::int32_t v = 0;
			if (arr.get<std::int32_t>(i, v) == Status::Ok) {
				g_cap.merged.push_back(v);
			}
		}
	}

	void on_divmod_ok(std::int32_t q, std::int32_t r) {
		g_cap.got_ok = true;
		g_cap.quot = q;
		g_cap.rem = r;
	}

	void on_aux_ok(Bytes aux) {
		g_cap.got_ok = true;
		g_cap.aux_reply.assign(aux.begin(), aux.end());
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

	void on_conc_add_ok(std::int32_t result, const ResponseRxContext& ctx) {
		g_conc.got_add = true;
		g_conc.add_val = result;
		g_conc.add_tx = ctx.tx_id;
	}

	void on_conc_divmod_ok(std::int32_t q, std::int32_t r, const ResponseRxContext& ctx) {
		g_conc.got_divmod = true;
		g_conc.quot = q;
		g_conc.rem = r;
		g_conc.divmod_tx = ctx.tx_id;
	}

	void on_conc_slow_ok(std::int32_t result, const ResponseRxContext& ctx) {
		g_conc.got_slow = true;
		g_conc.slow_val = result;
		g_conc.slow_tx = ctx.tx_id;
	}

	class NodeRpc : public ::testing::Test {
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
			g_ping_count = 0;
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

} // namespace

// ---- Happy paths ----

TEST_F(NodeRpc, SimpleAdditionRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok>(server_id, EndpointId(1u), std::int32_t{ 17 },
	                                      std::int32_t{ 25 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.sum, 42);
	expect_idle();
}

TEST_F(NodeRpc, VoidRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(2u, rpc_ping));

	ASSERT_EQ((client.rpc<on_ping_ok>(server_id, EndpointId(2u))), Status::Ok);
	poll_both();

	EXPECT_EQ(g_ping_count, 1);
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeRpc, ArrayMergeRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(3u, rpc_merge_arrays));

	const std::array<std::int32_t, 2u> a{ 1, 2 };
	const std::array<std::int32_t, 2u> b{ 3, 4 };
	const helpers::Span<const std::int32_t> sa(a.data(), a.size());
	const helpers::Span<const std::int32_t> sb(b.data(), b.size());

	ASSERT_EQ((client.rpc<on_merge_ok>(server_id, EndpointId(3u), sa, sb)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	ASSERT_EQ(g_cap.merged.size(), 4u);
	EXPECT_EQ(g_cap.merged[0], 1);
	EXPECT_EQ(g_cap.merged[1], 2);
	EXPECT_EQ(g_cap.merged[2], 3);
	EXPECT_EQ(g_cap.merged[3], 4);
	expect_idle();
}

TEST_F(NodeRpc, TupleTwoReturnsRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(4u, rpc_divmod));

	ASSERT_EQ((client.rpc<on_divmod_ok>(server_id, EndpointId(4u), std::int32_t{ 17 },
	                                         std::int32_t{ 5 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.quot, 3);
	EXPECT_EQ(g_cap.rem, 2);
	expect_idle();
}

// ---- App-level error pathways ----

TEST_F(NodeRpc, BadArgCountTriggersAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ(
		(client.rpc<on_add_ok, on_app_err>(server_id, EndpointId(1u), std::int32_t{ 17 })),
		Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	expect_idle();
}

TEST_F(NodeRpc, BadArgTypeTriggersAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok, on_app_err>(server_id, EndpointId(1u), std::int32_t{ 17 },
	                                                  std::string_view{ "oops" })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	expect_idle();
}

TEST_F(NodeRpc, HandlerErrorWithPayloadTriggersAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<state::EndpointEntry, 1u> eps{ { EndpointId(5u), raw_fail_with_payload,
		                                              nullptr } };
	server.set_rpc_endpoints(helpers::Span<const state::EndpointEntry>(eps.data(), eps.size()));

	ASSERT_EQ((client.rpc<on_add_ok, on_app_err_ctx>(server_id, EndpointId(5u))), Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::error());
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::rpc());
	ASSERT_EQ(g_cap.err_payload.size(), 3u);
	EXPECT_EQ(g_cap.err_payload[0], 0xE1u);
	EXPECT_EQ(g_cap.err_payload[1], 0xE2u);
	EXPECT_EQ(g_cap.err_payload[2], 0xE3u);
	expect_idle();
}

TEST_F(NodeRpc, ReplyTypeMismatchTriggersAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(6u, rpc_return_str));

	ASSERT_EQ((client.rpc<on_add_ok, on_app_err>(server_id, EndpointId(6u))), Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	expect_idle();
}

TEST_F(NodeRpc, AppErrorWithoutErrorHandlerIsIgnored) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok>(server_id, EndpointId(1u), std::int32_t{ 17 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

// ---- _CTX / _SLOW / _SLOW_CTX endpoints ----

TEST_F(NodeRpc, CtxEndpointEchoesAuxData) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT_CTX(7u, rpc_echo_aux_ctx));

	const std::array<std::uint8_t, 3u> aux{ 0xCAu, 0xFEu, 0xBAu };
	RequestOptions opts{};
	opts.aux_data = as_bytes(aux);

	ASSERT_EQ((client.rpc_opts<on_aux_ok>(server_id, EndpointId(7u), opts)), Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	ASSERT_EQ(g_cap.aux_reply.size(), aux.size());
	EXPECT_TRUE(std::equal(g_cap.aux_reply.begin(), g_cap.aux_reply.end(), aux.begin()));
	expect_idle();
}

TEST_F(NodeRpc, SlowEndpointSendsSeparateAckBeforeResponse) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT_SLOW(8u, rpc_add_slow));

	ASSERT_EQ((client.rpc<on_add_ok>(server_id, EndpointId(8u), std::int32_t{ 20 },
	                                      std::int32_t{ 22 })),
	          Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(server.poll(), Status::Ok);
	}
	EXPECT_EQ(tr_cli.pending_rx(), 2u); // standalone ACK + separate RESPONSE

	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(client.poll(), Status::Ok);
	}
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.sum, 42);
	expect_idle();
}

TEST_F(NodeRpc, SlowCtxEndpointSendsSeparateAckAndEchoesAuxData) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server,
	                           LICOM_DEFINE_RPC_ENDPOINT_SLOW_CTX(9u, rpc_echo_aux_slow_ctx));

	const std::array<std::uint8_t, 2u> aux{ 0xDEu, 0xADu };
	RequestOptions opts{};
	opts.aux_data = as_bytes(aux);

	ASSERT_EQ((client.rpc_opts<on_aux_ok>(server_id, EndpointId(9u), opts)), Status::Ok);
	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(server.poll(), Status::Ok);
	}
	EXPECT_EQ(tr_cli.pending_rx(), 2u); // standalone ACK + separate RESPONSE

	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(client.poll(), Status::Ok);
	}
	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	ASSERT_EQ(g_cap.aux_reply.size(), aux.size());
	EXPECT_TRUE(std::equal(g_cap.aux_reply.begin(), g_cap.aux_reply.end(), aux.begin()));
	expect_idle();
}

// ---- Transport-level error & handler combos ----

TEST_F(NodeRpc, UnknownEndpointTriggersTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok, on_net_err>(server_id, EndpointId(99u), std::int32_t{ 1 },
	                                                  std::int32_t{ 2 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::rpc());
	expect_idle();
}

TEST_F(NodeRpc, TimeoutTriggersTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect(300u));
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok_ctx, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), std::int32_t{ 1 }, std::int32_t{ 2 })),
	          Status::Ok);

	clk.advance_ms(400u); // server never polled
	client.tick();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeRpc, ThreeArgComboHappyPathWithContext) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok_ctx, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), std::int32_t{ 10 }, std::int32_t{ 32 })),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.sum, 42);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::rpc());
	expect_idle();
}

TEST_F(NodeRpc, ThreeArgComboAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok_ctx, on_app_err, on_net_err>(server_id, EndpointId(1u),
	                                                                  std::int32_t{ 10 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_TRUE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.status, ResponseStatus::bad_args());
	expect_idle();
}

TEST_F(NodeRpc, TwoArgAppErrOnlyIgnoresTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc<on_add_ok, on_app_err>(server_id, EndpointId(99u), std::int32_t{ 1 },
	                                                  std::int32_t{ 2 })),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

TEST_F(NodeRpc, TwoArgNetErrOnlyIgnoresAppError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ(
		(client.rpc<on_add_ok, on_net_err>(server_id, EndpointId(1u), std::int32_t{ 17 })),
		Status::Ok);
	poll_both();

	EXPECT_FALSE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	expect_idle();
}

// ---- Concurrency, overflow & retransmission ----

TEST_F(NodeRpc, ConcurrentInFlightRpcsRouteToCorrectCallbacks) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add),
	                           LICOM_DEFINE_RPC_ENDPOINT(4u, rpc_divmod),
	                           LICOM_DEFINE_RPC_ENDPOINT_SLOW(8u, rpc_add_slow));

	ASSERT_EQ((client.rpc<on_conc_add_ok>(server_id, EndpointId(1u), std::int32_t{ 10 },
	                                           std::int32_t{ 5 })),
	          Status::Ok);
	ASSERT_EQ((client.rpc<on_conc_divmod_ok>(server_id, EndpointId(4u), std::int32_t{ 23 },
	                                              std::int32_t{ 5 })),
	          Status::Ok);
	ASSERT_EQ((client.rpc<on_conc_slow_ok>(server_id, EndpointId(8u), std::int32_t{ 100 },
	                                            std::int32_t{ 23 })),
	          Status::Ok);

	for (int i = 0; i < 8; ++i) {
		ASSERT_EQ(client.poll(), Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
	}

	EXPECT_TRUE(g_conc.got_add);
	EXPECT_TRUE(g_conc.got_divmod);
	EXPECT_TRUE(g_conc.got_slow);
	EXPECT_EQ(g_conc.add_val, 15);
	EXPECT_EQ(g_conc.quot, 4);
	EXPECT_EQ(g_conc.rem, 3);
	EXPECT_EQ(g_conc.slow_val, 123);
	EXPECT_NE(g_conc.add_tx, g_conc.divmod_tx);
	EXPECT_NE(g_conc.add_tx, g_conc.slow_tx);
	EXPECT_NE(g_conc.divmod_tx, g_conc.slow_tx);
	expect_idle();
}

TEST_F(NodeRpc, OversizedArgumentsFailLocallyWithNoResources) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	std::vector<std::uint8_t> huge(LICOM_MAX_MESSAGE + 32u, 0x42u);
	const Bytes huge_span(huge.data(), huge.size());

	EXPECT_EQ(
		(client.rpc<on_add_ok, on_app_err, on_net_err>(server_id, EndpointId(1u), huge_span)),
		Status::NoResources);
	expect_idle();
}

TEST_F(NodeRpc, DroppedFirstRequestRetriesAndSucceeds) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u));
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	bool dropped_once = false;
	net.set_drop_predicate([&dropped_once](const SimPacket&) {
		if (!dropped_once) {
			dropped_once = true;
			return true;
		}
		return false;
	});

	ASSERT_EQ((client.rpc<on_add_ok, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), std::int32_t{ 19 }, std::int32_t{ 23 })),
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
	EXPECT_EQ(g_cap.sum, 42);
	expect_idle();
}

// ---- Introspection (0xFFFF) ----

TEST_F(NodeRpc, IntrospectEmpty) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS_EMPTY(server); // 0 user endpoints

	ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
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

TEST_F(NodeRpc, IntrospectMissingTableReturnsTransportError) {
	ASSERT_NO_FATAL_FAILURE(connect());
	server.set_rpc_endpoints({});

	ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	EXPECT_FALSE(g_insp.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_TRUE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.fail_reason, NackReason::not_found());
	expect_idle();
}

TEST_F(NodeRpc, IntrospectSingleEndpoint) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc_inspect<on_inspect_ok_ctx, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(g_insp.got_ok);
	EXPECT_EQ(g_insp.peer, server_id);
	EXPECT_EQ(g_insp.srv, ApplicationService::rpc());
	EXPECT_EQ(g_insp.total, 1u);
	EXPECT_EQ(g_insp.count, 1u);
	ASSERT_EQ(g_insp.entries.size(), 1u);

	const auto& e = g_insp.entries[0];
	EXPECT_EQ(e.endpoint_id, EndpointId(1u));
	EXPECT_EQ(e.name, "rpc_add");
	EXPECT_EQ(e.argc, 2u);
	ASSERT_EQ(e.arg_specs.size(), 2u);
	EXPECT_EQ(e.arg_specs[0], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_EQ(e.arg_specs[1], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_EQ(e.retc, 1u);
	ASSERT_EQ(e.ret_specs.size(), 1u);
	EXPECT_EQ(e.ret_specs[0], simpleargs::type_of_v<std::int32_t>.raw());
	expect_idle();
}

TEST_F(NodeRpc, IntrospectVoidArrayAndTupleSpecs) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(2u, rpc_ping),
	                           LICOM_DEFINE_RPC_ENDPOINT(3u, rpc_merge_arrays),
	                           LICOM_DEFINE_RPC_ENDPOINT(4u, rpc_divmod));

	ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();

	ASSERT_TRUE(g_insp.got_ok);
	ASSERT_EQ(g_insp.total, 3u);
	ASSERT_EQ(g_insp.count, 3u);

	// rpc_ping: void()
	const auto& ping = g_insp.entries[0];
	EXPECT_EQ(ping.endpoint_id, EndpointId(2u));
	EXPECT_EQ(ping.argc, 0u);
	EXPECT_TRUE(ping.arg_specs.empty());
	EXPECT_EQ(ping.retc, 0u);
	EXPECT_TRUE(ping.ret_specs.empty());

	// rpc_merge_arrays: Span<const int32_t>(ArrayView, ArrayView)
	const auto& merge = g_insp.entries[1];
	EXPECT_EQ(merge.endpoint_id, EndpointId(3u));
	EXPECT_EQ(merge.argc, 2u);
	ASSERT_EQ(merge.arg_specs.size(), 8u); // two [ARRAY, elem, K_lo, K_hi] specs
	EXPECT_EQ(merge.arg_specs[0], simpleargs::Type::array().raw());
	EXPECT_EQ(merge.arg_specs[2], 0u);
	EXPECT_EQ(merge.arg_specs[3], 0u);
	EXPECT_EQ(merge.arg_specs[4], simpleargs::Type::array().raw());
	EXPECT_EQ(merge.retc, 1u);
	ASSERT_EQ(merge.ret_specs.size(), 4u);
	EXPECT_EQ(merge.ret_specs[0], simpleargs::Type::array().raw());
	EXPECT_EQ(merge.ret_specs[1], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_EQ(merge.ret_specs[2], 0u);
	EXPECT_EQ(merge.ret_specs[3], 0u);

	// rpc_divmod: tuple<int32_t, int32_t>(int32_t, int32_t)
	const auto& divmod = g_insp.entries[2];
	EXPECT_EQ(divmod.endpoint_id, EndpointId(4u));
	EXPECT_EQ(divmod.argc, 2u);
	EXPECT_EQ(divmod.retc, 2u);
	ASSERT_EQ(divmod.ret_specs.size(), 2u);
	EXPECT_EQ(divmod.ret_specs[0], simpleargs::type_of_v<std::int32_t>.raw());
	EXPECT_EQ(divmod.ret_specs[1], simpleargs::type_of_v<std::int32_t>.raw());
	expect_idle();
}

TEST_F(NodeRpc, IntrospectOutOfRangeStartIndexReturnsEmptyPage) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id,
	                                                                          /*start_index=*/5u)),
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

TEST_F(NodeRpc, IntrospectThirtyThreeUncappedAndPaginated) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_RPC_ENDPOINTS(
		server, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(2u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(3u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(4u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(5u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(6u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(7u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(8u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(9u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(10u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(11u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(12u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(13u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(14u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(15u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(16u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(17u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(18u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(19u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(20u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(21u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(22u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(23u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(24u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(25u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(26u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(27u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(28u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(29u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(30u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(31u, rpc_add), LICOM_DEFINE_RPC_ENDPOINT(32u, rpc_add),
		LICOM_DEFINE_RPC_ENDPOINT(33u, rpc_add));

	// Uncapped (max_entries = 0) returns as many as fit in one message.
	ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(server_id)),
	          Status::Ok);
	poll_both();
	ASSERT_TRUE(g_insp.got_ok);
	EXPECT_EQ(g_insp.total, 33u);
	EXPECT_GT(g_insp.count, 0u);
	EXPECT_LE(g_insp.count, 33u);

	// Paginated with max_entries = 10 walks all 33 entries cleanly.
	std::uint16_t offset = 0u;
	std::uint16_t seen = 0u;
	std::uint16_t total = 33u;

	while (offset < total) {
		g_insp.reset();
		ASSERT_EQ((client.rpc_inspect<on_inspect_ok, on_app_err, on_net_err>(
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
			EXPECT_EQ(g_insp.entries[i].name, "rpc_add");
		}
		offset = static_cast<std::uint16_t>(offset + g_insp.count);
		seen = static_cast<std::uint16_t>(seen + g_insp.count);
		total = g_insp.total;
	}

	EXPECT_EQ(offset, 33u);
	EXPECT_EQ(seen, 33u);
	expect_idle();
}

// ---- Cross-feature sanity: RPC + Security + Timing ----

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING &&          \
	LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
TEST_F(NodeRpc, SecuredRpcOverAes128GcmRoundTrip) {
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
	LICOM_DEFINE_RPC_ENDPOINTS(sec_srv, LICOM_DEFINE_RPC_ENDPOINT(1u, rpc_add));

	ASSERT_EQ(sec_srv.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_cli.advertise(60u), Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	RequestOptions opts{};
#if LICOM_ENABLE_TIMING
	opts.exec_deadline = Duration::milliseconds(100u);
	opts.delivery_deadline = Duration::milliseconds(50u);
#endif

	ASSERT_EQ((sec_cli.rpc_opts<on_add_ok_ctx, on_app_err, on_net_err>(
				  server_id, EndpointId(1u), opts, std::int32_t{ 21 }, std::int32_t{ 21 })),
	          Status::Ok);
	ASSERT_EQ(sec_srv.poll(), Status::Ok);
	ASSERT_EQ(sec_cli.poll(), Status::Ok);

	EXPECT_TRUE(g_cap.got_ok);
	EXPECT_FALSE(g_cap.got_app_err);
	EXPECT_FALSE(g_cap.got_net_err);
	EXPECT_EQ(g_cap.sum, 42);
	EXPECT_EQ(g_cap.peer, server_id);
	EXPECT_EQ(g_cap.srv, ApplicationService::rpc());
}
#endif // LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_AES128_GCM_AEAD && LICOM_ENABLE_TIMING && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#endif // LICOM_ENABLE_RPC
