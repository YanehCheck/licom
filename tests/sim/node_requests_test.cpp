#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/state/endpoints.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/modifiers.hpp"
#include "licom/types/reason.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;

	using Bytes = helpers::Span<const std::uint8_t>;

	ResponseStatus echo_handler(Bytes payload, helpers::Span<std::uint8_t> out,
	                            std::size_t& out_len, const RequestRxContext&) {
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	ResponseStatus error_handler(Bytes, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                             const RequestRxContext&) {
		out_len = 0u;
		return ResponseStatus::error();
	}

	std::size_t g_room = 0u; // output size last offered to fill_handler

	ResponseStatus fill_handler(Bytes, helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                            const RequestRxContext&) {
		g_room = out.size();
		std::fill(out.begin(), out.end(), std::uint8_t{ 0x5Au });
		out_len = out.size();
		return ResponseStatus::ok();
	}

	ResponseStatus overclaim_handler(Bytes, helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                                 const RequestRxContext&) {
		out_len = out.size() + 1u; // claims too much without writing out of bounds
		return ResponseStatus::ok();
	}

	struct RespCapture {
		bool got_response = false;
		bool got_failure = false;
		NodeId peer{};
		ApplicationService srv{};
		TransactionId tx_id{};
		ResponseStatus status{};
		NackReason fail_reason{};
		std::vector<std::uint8_t> payload;
		uint32_t failures = 0u;
		state::SectionModifiers modifiers{};

		static void on_response(ResponseStatus status, Bytes payload, const ResponseRxContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			self->got_response = true;
			self->peer = ctx.sender;
			self->srv = ctx.srv;
			self->tx_id = ctx.tx_id;
			self->status = status;
			self->payload.assign(payload.begin(), payload.end());
			self->modifiers = ctx.modifiers;
		}

		static void on_failure(NackReason reason, const RequestFailureContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			self->got_failure = true;
			self->peer = ctx.dest;
			self->srv = ctx.srv;
			self->tx_id = ctx.tx_id;
			self->fail_reason = reason;
			self->failures++;
		}
	};

	class NodeReqResp : public ::testing::Test {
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

		RespCapture cap;
		TransactionId sent_tx{};

		std::array<std::uint8_t, LICOM_MAX_MESSAGE> rx_buf{};
		std::size_t rx_len = 0u;

		// -- Setup --

		void init_client(std::uint32_t timeout_ms = 2000u, std::uint16_t max_rx = 0u) {
			auto cfg = make_quiet_cfg(client_id);
			cfg.request_timeout_ms = timeout_ms;
			cfg.capabilities.max_rx = max_rx;
			ASSERT_EQ(client.init(cfg), Status::Ok);
		}

		// Real server and client that have discovered each other.
		void connect(std::uint32_t timeout_ms = 2000u, std::uint16_t client_max_rx = 0u) {
			ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
			ASSERT_NO_FATAL_FAILURE(init_client(timeout_ms, client_max_rx));
			ASSERT_EQ(server.advertise(60u), Status::Ok);
			ASSERT_EQ(client.advertise(60u), Status::Ok);
			ASSERT_NO_FATAL_FAILURE(poll_both());
		}

		// Client only; the server is a peer table entry that the test drives by hand.
		void connect_fake_server(std::uint32_t timeout_ms = 2000u, std::uint16_t max_rx = 0u) {
			ASSERT_NO_FATAL_FAILURE(init_client(timeout_ms));
			Capabilities caps{};
			caps.max_rx = max_rx;
			ASSERT_NE(client.state().peers.upsert(server_id, srv_addr, fake_epoch, caps, 60000u,
			                                      clk.now_ms(), false, {}),
			          nullptr);
		}

		void poll_both() {
			ASSERT_EQ(server.poll(), Status::Ok);
			ASSERT_EQ(client.poll(), Status::Ok);
		}

		Status request(Bytes payload, std::uint16_t endpoint = 1u) {
			RequestOptions opts{};
			opts.user_ctx = &cap;
			opts.out_tx_id = &sent_tx;

			return client.request(server_id, EndpointId(endpoint), payload,
			                      &RespCapture::on_response, &RespCapture::on_failure, opts);
		}

		void advance_and_tick(std::uint32_t ms) {
			clk.advance_ms(ms);
			client.tick();
		}

		template <typename Section>
		void inject(SimTransport& from, const state::LinkAddress& to, const wire::CommonHeader& hdr,
		            const Section& section) {
			std::array<std::uint8_t, 64u> buf{};
			wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			ASSERT_EQ(mb.write_section(section), Status::Ok);
			ASSERT_EQ(from.send_unicast(to, mb.written(), Priority::default_value()), Status::Ok);
		}

		wire::CommonHeader header(NodeId from, NodeId to, std::uint16_t seq) const {
			wire::CommonHeader hdr{};
			hdr.sender = from;
			hdr.destination = to;
			hdr.sequence = SequenceNumber(seq);
			hdr.epoch = fake_epoch;
			return hdr;
		}

		void fake_nack(std::uint16_t seq, SequenceNumber acked, NackReason reason) {
			wire::AckSection nack{};
			nack.nack = true;
			nack.seq = acked;
			nack.reason = reason;
			inject(tr_srv, cli_addr, header(server_id, client_id, seq), nack);
		}

		void fake_response(std::uint16_t seq, TransactionId tx_id, Bytes payload) {
			wire::ResponseSection resp{};
			resp.srv = ApplicationService::message();
			resp.tx_id = tx_id;
			resp.status = ResponseStatus::ok();
			resp.payload = payload;
			inject(tr_srv, cli_addr, header(server_id, client_id, seq), resp);
		}

		// Sections of the next datagram queued for tr. Spans point into rx_buf.
		std::vector<wire::ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}

		void expect_response(ResponseStatus status, Bytes payload = Bytes{}) {
			EXPECT_TRUE(cap.got_response);
			EXPECT_FALSE(cap.got_failure);
			EXPECT_EQ(cap.peer, server_id);
			EXPECT_EQ(cap.srv, ApplicationService::message());
			EXPECT_EQ(cap.tx_id, sent_tx);
			EXPECT_EQ(cap.status, status);
			ASSERT_EQ(cap.payload.size(), payload.size());
			EXPECT_TRUE(std::equal(cap.payload.begin(), cap.payload.end(), payload.begin()));
		}

		void expect_failure(NackReason reason) {
			EXPECT_FALSE(cap.got_response);
			EXPECT_TRUE(cap.got_failure);
			EXPECT_EQ(cap.peer, server_id);
			EXPECT_EQ(cap.srv, ApplicationService::message());
			EXPECT_EQ(cap.tx_id, sent_tx);
			EXPECT_EQ(cap.fail_reason, reason);
		}

		void expect_idle() {
			EXPECT_EQ(client.state().requests.size(), 0u);
			EXPECT_EQ(client.state().inflight.size(), 0u);
		}

		void expect_pending() {
			EXPECT_FALSE(cap.got_failure);
			EXPECT_EQ(client.state().requests.size(), 1u);
			EXPECT_EQ(client.state().inflight.size(), 1u);
		}

		template <typename... Sections>
		void inject_multi(SimTransport& from, const state::LinkAddress& to,
		                  const wire::CommonHeader& hdr, const Sections&... sections) {
			std::array<std::uint8_t, 128u> buf{};
			wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			((void) mb.write_section(sections), ...);
			ASSERT_EQ(from.send_unicast(to, mb.written(), Priority::default_value()), Status::Ok);
		}

		wire::ExtensionSection make_aux_data(Bytes payload, bool critical = false) {
			wire::ExtensionSection ext{};
			ext.vend = types::VendorExtensionSet(0);
			ext.critical = critical;
			ext.etype = types::ExtensionType::aux_data();
			ext.payload = payload;
			return ext;
		}

		wire::ExtensionSection make_unknown_ext(std::uint8_t vend, std::uint8_t etype,
		                                        bool critical, Bytes payload = Bytes{}) {
			wire::ExtensionSection ext{};
			ext.vend = types::VendorExtensionSet(vend);
			ext.critical = critical;
			ext.etype = types::ExtensionType(etype);
			ext.payload = payload;
			return ext;
		}
	};

	struct RetryCtx {
		licom::Node* node = nullptr;
		NodeId server{};
		int failures = 0;
		Status retry_status = Status::Ok;

		static void on_failure(NackReason reason, const RequestFailureContext& ctx) {
			auto* self = static_cast<RetryCtx*>(ctx.user_ctx);
			if (++self->failures == 1) {
				RequestOptions opts{};
				opts.user_ctx = self;
				self->retry_status = self->node->request(self->server, EndpointId(1u), Bytes{},
				                                         nullptr, &RetryCtx::on_failure, opts);
			}
		}
	};

	ResponseStatus huge_claim_handler(Bytes, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                                  const RequestRxContext&) {
		out_len = LICOM_MAX_MESSAGE * 2u;
		return ResponseStatus::ok();
	}

} // namespace

TEST_F(NodeReqResp, EchoRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 4u> data{ 0xDEu, 0xADu, 0xBEu, 0xEFu };

	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	poll_both();

	expect_response(ResponseStatus::ok(), as_bytes(data));
	expect_idle();
}

TEST_F(NodeReqResp, ZeroLengthPayloadRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));

	ASSERT_EQ(request(Bytes{}), Status::Ok);
	poll_both();

	expect_response(ResponseStatus::ok());
	expect_idle();
}

TEST_F(NodeReqResp, ErrorResponseRoundTrip) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, error_handler));
	const std::array<std::uint8_t, 2u> data{ 0x01u, 0x02u };

	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	poll_both();

	expect_response(ResponseStatus::error());
	expect_idle();
}

TEST_F(NodeReqResp, TwoClientsSendToServerBothSucceed) {
	SimStorage st_b;
	auto& tr_b = net.add_node(SimNetwork::make_addr(3u));
	licom::Node client_b(tr_b, clk, st_b, rng);

	ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
	ASSERT_NO_FATAL_FAILURE(init_client());
	ASSERT_EQ(client_b.init(make_quiet_cfg(NodeId(30u))), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.advertise(60u), Status::Ok);
	ASSERT_EQ(client_b.advertise(60u), Status::Ok);
	for (int i = 0; i < 8; ++i) {
		poll_both();
		ASSERT_EQ(client_b.poll(), Status::Ok);
	}
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));

	const std::array<std::uint8_t, 3u> data_a{ 0xAAu, 0x01u, 0x02u };
	const std::array<std::uint8_t, 3u> data_b{ 0xBBu, 0x03u, 0x04u };
	RespCapture cap_b;
	TransactionId tx_b{};
	RequestOptions opts_b{};
	opts_b.user_ctx = &cap_b;
	opts_b.out_tx_id = &tx_b;

	ASSERT_EQ(request(as_bytes(data_a)), Status::Ok);
	ASSERT_EQ(client_b.request(server_id, EndpointId(1u), as_bytes(data_b),
	                           &RespCapture::on_response, &RespCapture::on_failure, opts_b),
	          Status::Ok);
	for (int i = 0; i < 8; ++i) {
		poll_both();
		ASSERT_EQ(client_b.poll(), Status::Ok);
	}

	expect_response(ResponseStatus::ok(), as_bytes(data_a));
	expect_idle();

	EXPECT_TRUE(cap_b.got_response);
	EXPECT_FALSE(cap_b.got_failure);
	EXPECT_EQ(cap_b.peer, server_id);
	EXPECT_EQ(cap_b.tx_id, tx_b);
	EXPECT_EQ(cap_b.status, ResponseStatus::ok());
	ASSERT_EQ(cap_b.payload.size(), data_b.size());
	EXPECT_TRUE(std::equal(cap_b.payload.begin(), cap_b.payload.end(), data_b.begin()));
	EXPECT_EQ(client_b.state().requests.size(), 0u);
}

TEST_F(NodeReqResp, RequestToUnknownPeerFailsLocally) {
	ASSERT_NO_FATAL_FAILURE(init_client());
	const std::array<std::uint8_t, 1u> data{ 0x01u };

	EXPECT_EQ(request(as_bytes(data)), Status::NotFound);

	EXPECT_FALSE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);
	expect_idle();
}

TEST_F(NodeReqResp, InvalidRequestArgumentsReturnBadValue) {
	const std::array<std::uint8_t, 1u> data{ 0x01u };

	// Before init().
	EXPECT_EQ(request(as_bytes(data)), Status::BadValue);

	// Broadcast destination.
	ASSERT_NO_FATAL_FAILURE(init_client());

	RequestOptions opts{};
	opts.user_ctx = &cap;
	EXPECT_EQ(client.request(NodeId::broadcast(), EndpointId(1u), as_bytes(data),
	                         &RespCapture::on_response, &RespCapture::on_failure, opts),
	          Status::BadValue);

	// Halted node.
	ASSERT_EQ(client.leave(), Status::Ok);
	EXPECT_EQ(request(as_bytes(data)), Status::BadValue);
}

TEST_F(NodeReqResp, ExceedPeerMaxRxReturnsTooLargeAndCleansUp) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(2000u, config::kMinMessageSize));
	const std::array<std::uint8_t, config::kMinMessageSize> oversized{};

	EXPECT_EQ(request(as_bytes(oversized)), Status::TooLarge);

	expect_idle();
}

TEST_F(NodeReqResp, ExceedClientMaxRequestsReturnsNoResources) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 1u> data{ 0x55u };

	for (std::size_t i = 0u; i < config::kMaxRequests; ++i) {
		ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	}
	EXPECT_EQ(client.state().requests.size(), config::kMaxRequests);

	// One more fails immediately and leaves the table intact.
	EXPECT_EQ(request(as_bytes(data)), Status::NoResources);
	EXPECT_FALSE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);
	EXPECT_EQ(client.state().requests.size(), config::kMaxRequests);
}

TEST_F(NodeReqResp, UnknownEndpointReturnsNotFoundNack) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 1u> data{ 0x42u };

	ASSERT_EQ(request(as_bytes(data), 99u), Status::Ok);
	poll_both();

	expect_failure(NackReason::not_found());
	expect_idle();
}

TEST_F(NodeReqResp, NoEndpointsRegisteredReturnsNotFoundNack) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 1u> data{ 0x42u };

	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	poll_both();

	expect_failure(NackReason::not_found());
	expect_idle();
}

TEST_F(NodeReqResp, PermanentNackDoesNotRetry) {
	ASSERT_NO_FATAL_FAILURE(connect(1000u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 2u> data{ 0x11u, 0x22u };

	ASSERT_EQ(request(as_bytes(data), 99u), Status::Ok);
	poll_both();

	expect_failure(NackReason::not_found());
	expect_idle();

	advance_and_tick(2000u);
	expect_idle();
}

TEST_F(NodeReqResp, UnsupportedServiceReturnsUnsupportedNack) {
	ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
	ASSERT_NE(server.state().peers.upsert(client_id, cli_addr, fake_epoch, {}, 60000u, clk.now_ms(),
	                                      false, {}),
	          nullptr);

	// Raw REQUEST with an unsupported service id.
	auto hdr = header(client_id, server_id, 1u);
	hdr.ack_requested = true;
	wire::RequestSection req{};
	req.srv = ApplicationService(7u);
	req.tx_id = TransactionId(1u);
	req.endpoint_id = EndpointId(1u);
	inject(tr_cli, srv_addr, hdr, req);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto frame = next_frame(tr_cli);
	ASSERT_FALSE(frame.empty());
	ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
	EXPECT_TRUE(frame[0].data.ack.nack);
	EXPECT_EQ(frame[0].data.ack.seq, SequenceNumber(1u));
	EXPECT_EQ(frame[0].data.ack.reason, NackReason::unsupported());
}

TEST_F(NodeReqResp, TransientNackSucceedsOnThirdRetry) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(5000u));
	const std::array<std::uint8_t, 2u> data{ 0xAAu, 0xBBu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	const auto* req = client.state().requests.find(server_id, sent_tx.raw());
	ASSERT_NE(req, nullptr);
	const SequenceNumber req_seq = req->seq;

	// Attempt 1: busy, so the client keeps waiting.
	fake_nack(1u, req_seq, NackReason::busy());
	ASSERT_EQ(client.poll(), Status::Ok);
	expect_pending();

	// Attempt 2: busy again.
	advance_and_tick(500u);
	fake_nack(2u, req_seq, NackReason::busy());
	ASSERT_EQ(client.poll(), Status::Ok);
	expect_pending();

	// Attempt 3: success.
	advance_and_tick(1000u);
	EXPECT_EQ(tr_srv.pending_rx(), 3u);
	fake_response(3u, sent_tx, as_bytes(data));
	ASSERT_EQ(client.poll(), Status::Ok);

	expect_response(ResponseStatus::ok(), as_bytes(data));
	expect_idle();
}

TEST_F(NodeReqResp, TransientNackExhaustsRetriesAndFails) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(60000u));
	const std::array<std::uint8_t, 2u> data{ 0xCCu, 0xDDu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	const auto* req = client.state().requests.find(server_id, sent_tx.raw());
	ASSERT_NE(req, nullptr);
	const SequenceNumber req_seq = req->seq;

	for (std::size_t i = 0u; i < state::InflightTable::kMaxTransmissions && !cap.got_failure; ++i) {
		fake_nack(static_cast<std::uint16_t>(i + 1u), req_seq, NackReason::busy());
		ASSERT_EQ(client.poll(), Status::Ok);
		advance_and_tick(2000u);
	}

	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, RequestTimeoutFiresUnspecifiedFailure) {
	ASSERT_NO_FATAL_FAILURE(connect(500u));
	const std::array<std::uint8_t, 1u> data{ 0xAAu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);

	advance_and_tick(600u); // server is never polled

	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, CustomPerRequestTimeoutOverridesDefault) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(10000u));
	const std::array<std::uint8_t, 1u> data{ 0x99u };
	RequestOptions opts{};
	opts.user_ctx = &cap;
	opts.out_tx_id = &sent_tx;
	opts.timeout_ms = 250u;
	ASSERT_EQ(client.request(server_id, EndpointId(1u), as_bytes(data), &RespCapture::on_response,
	                         &RespCapture::on_failure, opts),
	          Status::Ok);

	advance_and_tick(200u);
	EXPECT_FALSE(cap.got_failure);

	advance_and_tick(100u);
	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, FullyDroppedRequestFailsOnMaxRetries) {
	ASSERT_NO_FATAL_FAILURE(connect(60000u)); // longer than the retry window
	const std::array<std::uint8_t, 2u> data{ 0xDEu, 0xADu };
	net.drop_next(state::InflightTable::kMaxTransmissions);
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);

	for (std::size_t i = 0u; i < state::InflightTable::kMaxTransmissions && !cap.got_failure; ++i) {
		advance_and_tick(2000u);
	}

	EXPECT_EQ(net.dropped_count(), state::InflightTable::kMaxTransmissions);
	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, DroppedRequestSucceedsOnThirdAttempt) {
	ASSERT_NO_FATAL_FAILURE(connect(5000u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 2u> data{ 0xBEu, 0xEFu };

	net.drop_next(2u); // initial send and first retry
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	EXPECT_EQ(net.dropped_count(), 1u);
	expect_pending();

	advance_and_tick(500u);
	EXPECT_EQ(net.dropped_count(), 2u);
	expect_pending();

	advance_and_tick(1000u);
	poll_both();

	expect_response(ResponseStatus::ok(), as_bytes(data));
	expect_idle();
}

TEST_F(NodeReqResp, DuplicateRequestRunsHandlerOnlyOnce) {
	ASSERT_NO_FATAL_FAILURE(connect());
	int call_count = 0;
	auto counting_handler = [](Bytes payload, helpers::Span<std::uint8_t> out,
	                           std::size_t& out_len, const RequestRxContext& ctx) -> ResponseStatus {
		++(*static_cast<int*>(ctx.user_ctx));
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	};
	const std::array<state::EndpointEntry, 1u> eps{ { EndpointId(1u), counting_handler,
		                                              &call_count } };
	server.set_message_endpoints(helpers::Span<const state::EndpointEntry>(eps.data(), eps.size()));
	const std::array<std::uint8_t, 2u> data{ 0x12u, 0x34u };

	net.config().dup_rate = 1.0;
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	net.config().dup_rate = 0.0;
	poll_both();

	EXPECT_EQ(call_count, 1);
	expect_response(ResponseStatus::ok(), as_bytes(data));
	expect_idle();
}

TEST_F(NodeReqResp, DroppedResponseDuplicateRetryGetsAck) {
	ASSERT_NO_FATAL_FAILURE(connect(500u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 2u> data{ 0x55u, 0xAAu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);

	net.drop_next(1u); // lose the response
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(net.dropped_count(), 1u);

	// The retry is a duplicate, so the server only ACKs it.
	advance_and_tick(300u);
	poll_both();
	EXPECT_EQ(client.state().inflight.size(), 0u);
	EXPECT_EQ(client.state().requests.size(), 1u);
	EXPECT_FALSE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);

	advance_and_tick(300u);
	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, LateAndUnknownTxResponseAreIgnored) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(200u));
	const std::array<std::uint8_t, 1u> data{ 0x77u };

	fake_response(1u, TransactionId(42u), as_bytes(data)); // unknown tx_id
	ASSERT_EQ(client.poll(), Status::Ok);
	expect_idle();

	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	advance_and_tick(300u);
	ASSERT_TRUE(cap.got_failure);

	fake_response(2u, sent_tx, as_bytes(data)); // too late
	ASSERT_EQ(client.poll(), Status::Ok);
	EXPECT_FALSE(cap.got_response);
	expect_idle();
}

TEST_F(NodeReqResp, PeerRestartClearsPendingRequests) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 1u> data{ 0x01u };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	expect_pending();

	// Restart with a newer epoch.
	ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	expect_idle();
}

TEST_F(NodeReqResp, ServerLeaveClearsPendingRequests) {
	ASSERT_NO_FATAL_FAILURE(connect());
	const std::array<std::uint8_t, 1u> data{ 0x01u };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	expect_pending();

	ASSERT_EQ(server.leave(), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	expect_idle();
}

TEST_F(NodeReqResp, DefaultEndpointPiggybacksAckAndResponse) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));
	const std::array<std::uint8_t, 2u> data{ 0xAAu, 0xBBu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(tr_cli.pending_rx(), 1u);

	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 2u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
	EXPECT_FALSE(frame[0].data.ack.nack);
	ASSERT_EQ(frame[1].type, wire::SectionType::Response);
	EXPECT_EQ(frame[1].data.response.tx_id, sent_tx);
	EXPECT_EQ(frame[1].data.response.status, ResponseStatus::ok());
}

TEST_F(NodeReqResp, SlowEndpointSendsSeparateAckBeforeResponse) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT_SLOW(1u, echo_handler));
	const std::array<std::uint8_t, 2u> data{ 0xCCu, 0xDDu };
	ASSERT_EQ(request(as_bytes(data)), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	EXPECT_EQ(tr_cli.pending_rx(), 2u);

	const auto ack = next_frame(tr_cli);
	ASSERT_EQ(ack.size(), 1u);
	ASSERT_EQ(ack[0].type, wire::SectionType::Ack);
	EXPECT_FALSE(ack[0].data.ack.nack);

	const auto resp = next_frame(tr_cli);
	ASSERT_EQ(resp.size(), 1u);
	ASSERT_EQ(resp[0].type, wire::SectionType::Response);
	EXPECT_EQ(resp[0].data.response.tx_id, sent_tx);
	EXPECT_EQ(resp[0].data.response.status, ResponseStatus::ok());
}

TEST_F(NodeReqResp, PiggybackedAckReducesResponseRoom) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u, 64u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, fill_handler));
	ASSERT_EQ(request(Bytes{}), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_room, 47u); // 64 - 8 header - 5 response - 4 ACK
	const auto frame = next_frame(tr_cli);
	EXPECT_EQ(rx_len, 64u);
	ASSERT_EQ(frame.size(), 2u);
	ASSERT_EQ(frame[1].type, wire::SectionType::Response);
	EXPECT_EQ(frame[1].data.response.payload.size(), 47u);
}

TEST_F(NodeReqResp, SeparateAckLeavesMoreResponseRoom) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u, 64u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT_SLOW(1u, fill_handler));
	ASSERT_EQ(request(Bytes{}), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_room, 51u); // 64 - 8 header - 5 response
	next_frame(tr_cli);     // standalone ACK
	const auto frame = next_frame(tr_cli);
	EXPECT_EQ(rx_len, 64u);
	ASSERT_EQ(frame.size(), 1u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Response);
	EXPECT_EQ(frame[0].data.response.payload.size(), 51u);
}

TEST_F(NodeReqResp, OverclaimedResponseLengthIsNotSent) {
	ASSERT_NO_FATAL_FAILURE(connect(2000u, 64u));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, overclaim_handler));

	ASSERT_EQ(request(Bytes{}), Status::Ok);
	poll_both();

	EXPECT_FALSE(cap.got_response);
	EXPECT_FALSE(cap.got_failure);                 // not timed out yet
	EXPECT_EQ(client.state().inflight.size(), 0u); // ACK arrived
	EXPECT_EQ(client.state().requests.size(), 1u); // still waiting

	advance_and_tick(2000u);
	expect_failure(NackReason::unspecified());
	expect_idle();
}

TEST_F(NodeReqResp, LocalLeaveFailsEveryPendingRequestOnce) {
	ASSERT_NO_FATAL_FAILURE(connect());
	for (int i = 0; i < 3; ++i) {
		ASSERT_EQ(request(Bytes{}), Status::Ok);
	}

	ASSERT_EQ(client.leave(), Status::Ok);

	EXPECT_EQ(cap.failures, 3);
	expect_idle();
}

TEST_F(NodeReqResp, PeerTimeoutFailsPendingRequest) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(120000u)); // outlives the 60 s peer TTL
	ASSERT_EQ(request(Bytes{}), Status::Ok);

	advance_and_tick(60001u);

	expect_failure(NackReason::unspecified());
	EXPECT_EQ(cap.failures, 1);
	expect_idle();
}

TEST_F(NodeReqResp, RetryFromRestartCallbackSurvives) {
	ASSERT_NO_FATAL_FAILURE(connect());
	RetryCtx ctx{ &client, server_id };
	RequestOptions opts{};
	opts.user_ctx = &ctx;
	ASSERT_EQ(
		client.request(server_id, EndpointId(1u), Bytes{}, nullptr, &RetryCtx::on_failure, opts),
		Status::Ok);

	ASSERT_EQ(server.init(make_quiet_cfg(server_id)), Status::Ok);
	ASSERT_EQ(server.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_EQ(ctx.failures, 1);
	EXPECT_EQ(ctx.retry_status, Status::Ok);
	EXPECT_EQ(client.state().requests.size(), 1u);
	EXPECT_EQ(client.state().inflight.size(), 1u);
}

TEST_F(NodeReqResp, RequestFromLeaveCallbackIsRejected) {
	ASSERT_NO_FATAL_FAILURE(connect());
	RetryCtx ctx{ &client, server_id };
	RequestOptions opts{};
	opts.user_ctx = &ctx;
	ASSERT_EQ(
		client.request(server_id, EndpointId(1u), Bytes{}, nullptr, &RetryCtx::on_failure, opts),
		Status::Ok);

	ASSERT_EQ(client.leave(), Status::Ok);

	EXPECT_EQ(ctx.failures, 1);
	EXPECT_EQ(ctx.retry_status, Status::BadValue);
	expect_idle();
}

TEST_F(NodeReqResp, HugeClaimedResponseLengthIsContained) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, huge_claim_handler));

	ASSERT_EQ(request(Bytes{}), Status::Ok);
	poll_both();

	EXPECT_FALSE(cap.got_response);
	EXPECT_EQ(client.state().inflight.size(), 0u);
}

TEST_F(NodeReqResp, UnknownNonCriticalExtensionBeforeRequestIsSkipped) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));

	auto hdr = header(client_id, server_id, 10u);
	hdr.epoch = client.state().self_epoch;
	hdr.ack_requested = true;

	const std::array<std::uint8_t, 2u> ext_data{ 0x99u, 0x88u };
	const std::array<std::uint8_t, 3u> req_data{ 0x11u, 0x22u, 0x33u };
	wire::RequestSection req{};
	req.srv = ApplicationService::message();
	req.tx_id = TransactionId(7u);
	req.endpoint_id = EndpointId(1u);
	req.payload = as_bytes(req_data);

	inject_multi(tr_cli, srv_addr, hdr, make_unknown_ext(3u, 0x42u, false, as_bytes(ext_data)),
	             req);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 2u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
	ASSERT_EQ(frame[1].type, wire::SectionType::Response);
	EXPECT_EQ(frame[1].data.response.status, ResponseStatus::ok());
	EXPECT_EQ(frame[1].data.response.tx_id, TransactionId(7u));
	ASSERT_EQ(frame[1].data.response.payload.size(), req_data.size());
	EXPECT_TRUE(std::equal(frame[1].data.response.payload.begin(),
	                       frame[1].data.response.payload.end(), req_data.begin()));
}

TEST_F(NodeReqResp, UnknownCriticalExtensionDropsAndNacksUnsupported) {
	ASSERT_NO_FATAL_FAILURE(connect());
	int calls = 0;
	auto counting_handler = [](Bytes, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                           const RequestRxContext& ctx) -> ResponseStatus {
		++(*static_cast<int*>(ctx.user_ctx));
		out_len = 0u;
		return ResponseStatus::ok();
	};
	const std::array<state::EndpointEntry, 1u> eps{ { EndpointId(1u), counting_handler, &calls } };
	server.set_message_endpoints(helpers::Span<const state::EndpointEntry>(eps.data(), eps.size()));

	auto hdr = header(client_id, server_id, 10u);
	hdr.epoch = client.state().self_epoch;
	hdr.ack_requested = true;

	wire::RequestSection req{};
	req.srv = ApplicationService::message();
	req.tx_id = TransactionId(1u);
	req.endpoint_id = EndpointId(1u);

	inject_multi(tr_cli, srv_addr, hdr, make_unknown_ext(2u, 0x77u, true), req);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(calls, 0);
	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 1u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
	EXPECT_TRUE(frame[0].data.ack.nack);
	EXPECT_EQ(frame[0].data.ack.seq, SequenceNumber(10u));
	EXPECT_EQ(frame[0].data.ack.reason, NackReason::unsupported());
}

TEST_F(NodeReqResp, AuxDataModifierPassedToEndpointAndScoped) {
	ASSERT_NO_FATAL_FAILURE(connect());

	struct Capture {
		std::vector<std::vector<std::uint8_t>> seen_aux;
		int call_count = 0;
	} srv_cap;

	auto aux_handler = [](Bytes, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                      const RequestRxContext& ctx) -> ResponseStatus {
		auto* c = static_cast<Capture*>(ctx.user_ctx);
		++c->call_count;
		if (ctx.modifiers.has_modifier(types::ExtensionType::aux_data())) {
			const auto* span = ctx.modifiers.get_modifier(types::ExtensionType::aux_data());
			if (span != nullptr) {
				c->seen_aux.emplace_back(span->begin(), span->end());
			}
		}
		else {
			c->seen_aux.emplace_back();
		}
		out_len = 0u;
		return ResponseStatus::ok();
	};
	const std::array<state::EndpointEntry, 1u> eps{ { EndpointId(1u), aux_handler, &srv_cap } };
	server.set_message_endpoints(helpers::Span<const state::EndpointEntry>(eps.data(), eps.size()));

	const std::array<std::uint8_t, 3u> aux_bytes{ 0xCAu, 0xFEu, 0xBAu };
	wire::RequestSection req1{};
	req1.srv = ApplicationService::message();
	req1.tx_id = TransactionId(1u);
	req1.endpoint_id = EndpointId(1u);

	wire::RequestSection req2{};
	req2.srv = ApplicationService::message();
	req2.tx_id = TransactionId(2u);
	req2.endpoint_id = EndpointId(1u);

	auto hdr = header(client_id, server_id, 10u);
	hdr.epoch = client.state().self_epoch;
	hdr.ack_requested = false;

	// Batch: [AuxData] [req1] [req2] -> only req1 should see AuxData.
	inject_multi(tr_cli, srv_addr, hdr, make_aux_data(as_bytes(aux_bytes)), req1, req2);
	ASSERT_EQ(server.poll(), Status::Ok);

	ASSERT_EQ(srv_cap.call_count, 2);
	ASSERT_EQ(srv_cap.seen_aux.size(), 2u);
	ASSERT_EQ(srv_cap.seen_aux[0].size(), aux_bytes.size());
	EXPECT_TRUE(
		std::equal(srv_cap.seen_aux[0].begin(), srv_cap.seen_aux[0].end(), aux_bytes.begin()));
	EXPECT_TRUE(srv_cap.seen_aux[1].empty());
}

TEST_F(NodeReqResp, ChainedAuxDataUsesLastValueAndPassesResponseModifier) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(2000u));
	ASSERT_EQ(request(Bytes{}), Status::Ok);

	const std::array<std::uint8_t, 2u> aux_first{ 0x01u, 0x02u };
	const std::array<std::uint8_t, 2u> aux_last{ 0xFEu, 0xEDu };

	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();

	auto hdr = header(server_id, client_id, 1u);
	hdr.epoch = fake_epoch;

	inject_multi(tr_srv, cli_addr, hdr, make_aux_data(as_bytes(aux_first)),
	             make_unknown_ext(4u, 0x01u, false), make_aux_data(as_bytes(aux_last)), resp);
	ASSERT_EQ(client.poll(), Status::Ok);

	expect_response(ResponseStatus::ok());
	ASSERT_TRUE(cap.modifiers.has_modifier(types::ExtensionType::aux_data()));
	const auto* got = cap.modifiers.get_modifier(types::ExtensionType::aux_data());
	ASSERT_NE(got, nullptr);
	ASSERT_EQ(got->size(), aux_last.size());
	EXPECT_TRUE(std::equal(got->begin(), got->end(), aux_last.begin()));
}

#if !LICOM_ENABLE_TIMING
TEST_F(NodeReqResp, TimingWithoutSupportNacksReliableAndIgnoresBestEffort) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler));

	wire::TimingSection timing{};
	timing.time_in_seconds = false;
	timing.ttype = types::TimingType::timestamp();
	timing.time = 12345u;

	wire::RequestSection req{};
	req.srv = ApplicationService::message();
	req.tx_id = TransactionId(1u);
	req.endpoint_id = EndpointId(1u);

	// Reliable -> NACK(UNSUPPORTED)
	auto hdr_rel = header(client_id, server_id, 1u);
	hdr_rel.ack_requested = true;
	inject_multi(tr_cli, srv_addr, hdr_rel, timing, req);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto nack_frame = next_frame(tr_cli);
	ASSERT_EQ(nack_frame.size(), 1u);
	ASSERT_EQ(nack_frame[0].type, wire::SectionType::Ack);
	EXPECT_TRUE(nack_frame[0].data.ack.nack);
	EXPECT_EQ(nack_frame[0].data.ack.reason, NackReason::unsupported());

	// Best-effort -> TIMING ignored, request executes normally.
	auto hdr_be = header(client_id, server_id, 2u);
	hdr_be.ack_requested = false;
	req.tx_id = TransactionId(2u);
	inject_multi(tr_cli, srv_addr, hdr_be, timing, req);
	ASSERT_EQ(server.poll(), Status::Ok);

	const auto resp_frame = next_frame(tr_cli);
	ASSERT_EQ(resp_frame.size(), 1u);
	ASSERT_EQ(resp_frame[0].type, wire::SectionType::Response);
	EXPECT_EQ(resp_frame[0].data.response.tx_id, TransactionId(2u));
	EXPECT_EQ(resp_frame[0].data.response.status, ResponseStatus::ok());
}
#endif

TEST_F(NodeReqResp, RequestOptionsSendsPrioAndAuxData) {
	ASSERT_NO_FATAL_FAILURE(connect());

	struct Capture {
		bool called = false;
		std::vector<std::uint8_t> aux;
		std::vector<std::uint8_t> payload;
	} srv_cap;

	auto handler = [](Bytes payload, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                  const RequestRxContext& ctx) -> ResponseStatus {
		auto* c = static_cast<Capture*>(ctx.user_ctx);
		c->called = true;
		c->payload.assign(payload.begin(), payload.end());
		if (const auto* aux = ctx.modifiers.get_modifier(types::ExtensionType::aux_data());
		    aux != nullptr) {
			c->aux.assign(aux->begin(), aux->end());
		}
		out_len = 0u;
		return ResponseStatus::ok();
	};
	const std::array<state::EndpointEntry, 1u> eps{ { EndpointId(1u), handler, &srv_cap } };
	server.set_message_endpoints(helpers::Span<const state::EndpointEntry>(eps.data(), eps.size()));

	const std::array<std::uint8_t, 2u> req_data{ 0x12u, 0x34u };
	const std::array<std::uint8_t, 3u> aux_data{ 0xAAu, 0xBBu, 0xCCu };

	RequestOptions opts{};
	opts.prio = Priority(5u);
	opts.aux_data = as_bytes(aux_data);
	opts.user_ctx = &cap;
	opts.out_tx_id = &sent_tx;

	ASSERT_EQ(client.request(server_id, EndpointId(1u), as_bytes(req_data),
	                         &RespCapture::on_response, &RespCapture::on_failure,
	                         opts),
	          Status::Ok);
	poll_both();

	EXPECT_TRUE(srv_cap.called);
	ASSERT_EQ(srv_cap.payload.size(), req_data.size());
	EXPECT_TRUE(std::equal(srv_cap.payload.begin(), srv_cap.payload.end(), req_data.begin()));
	ASSERT_EQ(srv_cap.aux.size(), aux_data.size());
	EXPECT_TRUE(std::equal(srv_cap.aux.begin(), srv_cap.aux.end(), aux_data.begin()));
	expect_response(ResponseStatus::ok());
	expect_idle();
}

namespace {
	struct FancyCapture {
		bool got_ok = false;
		bool got_err = false;
		bool got_fail = false;
		ResponseStatus status{};
		NackReason reason{};
		std::vector<std::uint8_t> payload;

		void reset() {
			*this = FancyCapture{};
		}
	};

	FancyCapture g_fancy;

	void on_fancy_ok(Bytes payload, const ResponseRxContext&) {
		g_fancy.got_ok = true;
		g_fancy.payload.assign(payload.begin(), payload.end());
	}

	void on_fancy_err(ResponseStatus status, Bytes payload, const ResponseRxContext&) {
		g_fancy.got_err = true;
		g_fancy.status = status;
		g_fancy.payload.assign(payload.begin(), payload.end());
	}

	void on_fancy_fail(NackReason reason, const RequestFailureContext&) {
		g_fancy.got_fail = true;
		g_fancy.reason = reason;
	}
} // namespace

TEST_F(NodeReqResp, FancyRequestRoutesOkErrAndFailure) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo_handler),
	                               LICOM_DEFINE_MESSAGE_ENDPOINT(2u, error_handler));

	const std::array<std::uint8_t, 3u> data{ 0xAAu, 0xBBu, 0xCCu };

	// 1. OK response
	g_fancy.reset();
	ASSERT_EQ((client.request<on_fancy_ok, on_fancy_err, on_fancy_fail>(server_id, EndpointId(1u),
	                                                                    as_bytes(data))),
	          Status::Ok);
	poll_both();
	EXPECT_TRUE(g_fancy.got_ok);
	EXPECT_FALSE(g_fancy.got_err);
	EXPECT_FALSE(g_fancy.got_fail);
	ASSERT_EQ(g_fancy.payload.size(), data.size());
	EXPECT_TRUE(std::equal(g_fancy.payload.begin(), g_fancy.payload.end(), data.begin()));
	expect_idle();

	// 2. App-level error response
	g_fancy.reset();
	ASSERT_EQ((client.request<on_fancy_ok, on_fancy_err, on_fancy_fail>(server_id, EndpointId(2u),
	                                                                    as_bytes(data))),
	          Status::Ok);
	poll_both();
	EXPECT_FALSE(g_fancy.got_ok);
	EXPECT_TRUE(g_fancy.got_err);
	EXPECT_FALSE(g_fancy.got_fail);
	EXPECT_EQ(g_fancy.status, ResponseStatus::error());
	expect_idle();

	// 3. Transport failure (unknown endpoint NACK)
	g_fancy.reset();
	ASSERT_EQ((client.request<on_fancy_ok, on_fancy_err, on_fancy_fail>(server_id, EndpointId(99u),
	                                                                    as_bytes(data))),
	          Status::Ok);
	poll_both();
	EXPECT_FALSE(g_fancy.got_ok);
	EXPECT_FALSE(g_fancy.got_err);
	EXPECT_TRUE(g_fancy.got_fail);
	EXPECT_EQ(g_fancy.reason, NackReason::not_found());
	expect_idle();
}
