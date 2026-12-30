// TIMING modifiers: Request/Response and Publish/Subscribe.
// NOTE: replace this include block with the one from node_requests_test.cpp.
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

#include "licom/node.hpp"
#include "node_test_helpers.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"

#if LICOM_ENABLE_TIMING

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;

	using Bytes = helpers::Span<const std::uint8_t>;
	using TimeLeft = std::optional<std::chrono::microseconds>;

	// -1 means "no such deadline"; keeps gtest failure messages readable.
	std::int64_t us(const TimeLeft& t) {
		return t ? static_cast<std::int64_t>(t->count()) : -1;
	}

	NodeConfig make_cfg(NodeId id, bool synced) {
		NodeConfig cfg = make_quiet_cfg(id);
		cfg.clock_synchronized = synced;
		return cfg;
	}

	// What the handler observed. work_ms simulates time spent inside the handler.
	struct Probe {
		SimClock* clk = nullptr;
		std::uint32_t work_ms = 0u;
		std::uint32_t calls = 0u;
		std::vector<std::int64_t> left_at_entry;
		std::vector<std::int64_t> left_at_exit;
		std::optional<std::uint32_t> timestamp;
	};

	Probe g_probe;

	ResponseStatus probe_handler(Bytes, helpers::Span<std::uint8_t>, std::size_t& out_len,
	                             const RequestRxContext& ctx) {
		++g_probe.calls;
		g_probe.timestamp = ctx.modifiers.timestamp_us();
		g_probe.left_at_entry.push_back(us(ctx.modifiers.get_execution_time_left()));
		g_probe.clk->advance_ms(g_probe.work_ms);
		g_probe.left_at_exit.push_back(us(ctx.modifiers.get_execution_time_left()));
		out_len = 0u;
		return ResponseStatus::ok();
	}

	struct RespCapture {
		std::uint32_t responses = 0u;
		std::uint32_t failures = 0u;
		ResponseStatus status{};
		NackReason fail_reason{};
		state::SectionModifiers modifiers{}; // Timing values are copies; the clock stays live.

		static void on_response(ResponseStatus status,
		                        Bytes, const ResponseRxContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			++self->responses;
			self->status = status;
			self->modifiers = ctx.modifiers;
		}

		static void on_failure(NackReason reason, const RequestFailureContext& ctx) {
			auto* self = static_cast<RespCapture*>(ctx.user_ctx);
			++self->failures;
			self->fail_reason = reason;
		}
	};

	class NodeTimingReqResp : public ::testing::Test {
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

		void SetUp() override {
			g_probe = Probe{};
			g_probe.clk = &clk;
		}

		// -- Setup --

		// Real server and client that have discovered each other.
		void connect(bool server_synced = true) {
			ASSERT_EQ(server.init(make_cfg(server_id, server_synced)), Status::Ok);
			ASSERT_EQ(client.init(make_cfg(client_id, true)), Status::Ok);
			ASSERT_EQ(server.advertise(60u), Status::Ok);
			ASSERT_EQ(client.advertise(60u), Status::Ok);
			ASSERT_NO_FATAL_FAILURE(poll_both());
		}

		// Server only; the client is a peer table entry that the test drives by hand.
		void connect_fake_client() {
			ASSERT_EQ(server.init(make_cfg(server_id, true)), Status::Ok);
			ASSERT_NE(server.state().peers.upsert(client_id, cli_addr, fake_epoch, Capabilities{},
			                                      60000u, clk.now_ms(), false, {}),
			          nullptr);
		}

		// Client only; the server is driven by hand.
		void connect_fake_server(bool client_synced = true) {
			ASSERT_EQ(client.init(make_cfg(client_id, client_synced)), Status::Ok);
			ASSERT_NE(client.state().peers.upsert(server_id, srv_addr, fake_epoch, Capabilities{},
			                                      60000u, clk.now_ms(), false, {}),
			          nullptr);
		}

		void poll_both() {
			ASSERT_EQ(server.poll(), Status::Ok);
			ASSERT_EQ(client.poll(), Status::Ok);
		}

		Status request(RequestOptions opts = {}) {
			opts.user_ctx = &cap;
			opts.out_tx_id = &sent_tx;
			return client.request(server_id, EndpointId(1u), Bytes{}, &RespCapture::on_response,
			                      &RespCapture::on_failure, opts);
		}

		// -- Wire helpers --

		std::uint32_t now_us() const {
			return static_cast<std::uint32_t>(clk.now_ms() * 1000u);
		}

		static wire::TimingSection timing(TimingType type, Duration d) {
			wire::TimingSection t{};
			t.ttype = type;
			t.time = d.value;
			t.time_in_seconds = d.in_seconds;
			return t;
		}

		wire::TimingSection timestamp_now() const {
			return timing(TimingType::timestamp(), Duration::microseconds(now_us()));
		}

		static wire::RequestSection request_section(std::uint8_t tx_id) {
			wire::RequestSection req{};
			req.srv = ApplicationService::message();
			req.tx_id = TransactionId(tx_id);
			req.endpoint_id = EndpointId(1u);
			return req;
		}

		wire::CommonHeader header(NodeId from, NodeId to, std::uint16_t seq, bool reliable) const {
			wire::CommonHeader hdr{};
			hdr.sender = from;
			hdr.destination = to;
			hdr.sequence = SequenceNumber(seq);
			hdr.epoch = fake_epoch;
			hdr.ack_requested = reliable;
			return hdr;
		}

		template <typename... Sections>
		void inject(SimTransport& from, const state::LinkAddress& to, const wire::CommonHeader& hdr,
		            const Sections&... sections) {
			std::array<std::uint8_t, 128u> buf{};
			wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			const bool all_written = ((mb.write_section(sections) == Status::Ok) && ...);
			ASSERT_TRUE(all_written);
			ASSERT_EQ(from.send_unicast(to, mb.written(), Priority::default_value()), Status::Ok);
		}

		// Fake client -> server, reliable.
		template <typename... Sections>
		void send_to_server(std::uint16_t seq, const Sections&... sections) {
			inject(tr_cli, srv_addr, header(client_id, server_id, seq, true), sections...);
		}

		// Sections of the next datagram queued for tr. Spans point into rx_buf.
		std::vector<wire::ParsedSection> next_frame(SimTransport& tr) {
			return licom::test::next_frame(tr, rx_buf, rx_len);
		}

		void expect_nack(SimTransport& tr, std::uint16_t seq, NackReason reason) {
			const auto frame = next_frame(tr);
			ASSERT_EQ(frame.size(), 1u);
			ASSERT_EQ(frame[0].type, wire::SectionType::Ack);
			EXPECT_TRUE(frame[0].data.ack.nack);
			EXPECT_EQ(frame[0].data.ack.seq, SequenceNumber(seq));
			EXPECT_EQ(frame[0].data.ack.reason, reason);
		}

		void expect_no_frame(SimTransport& tr) {
			state::LinkAddress src{};
			EXPECT_EQ(
				tr.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, src),
				Status::WouldBlock);
		}
	};

} // namespace

// ---- Sending --------------------------------------------------------------

TEST_F(NodeTimingReqResp, RequestCarriesTimingBeforeRequest) {
	ASSERT_NO_FATAL_FAILURE(connect());
	clk.advance_ms(5u);
	RequestOptions opts{};
	opts.exec_deadline = Duration::milliseconds(20u);
	opts.delivery_deadline = Duration::milliseconds(10u);
	const std::uint32_t sent_at = now_us();
	ASSERT_EQ(request(opts), Status::Ok);

	const auto frame = next_frame(tr_srv);
	ASSERT_EQ(frame.size(), 4u);
	const TimingType kinds[] = { TimingType::timestamp(), TimingType::execution_deadline(),
		                         TimingType::delivery_deadline() };
	const std::uint32_t times[] = { sent_at, 20000u, 10000u };
	for (std::size_t i = 0u; i < 3u; ++i) {
		ASSERT_EQ(frame[i].type, wire::SectionType::Timing);
		EXPECT_EQ(frame[i].data.timing.ttype.raw(), kinds[i].raw());
		EXPECT_EQ(frame[i].data.timing.time, times[i]);
		EXPECT_FALSE(frame[i].data.timing.time_in_seconds);
	}
	EXPECT_EQ(frame[3].type, wire::SectionType::Request);
}

TEST_F(NodeTimingReqResp, ExplicitTimestampIsKept) {
	ASSERT_NO_FATAL_FAILURE(connect());
	clk.advance_ms(50u);
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.timestamp_us = 1234u;

	ASSERT_EQ(request(opts), Status::Ok);
	poll_both();

	EXPECT_EQ(g_probe.timestamp, std::optional<std::uint32_t>(1234u));
}

TEST_F(NodeTimingReqResp, NoOptionsMeansNoTiming) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));

	ASSERT_EQ(request(), Status::Ok);
	poll_both();

	ASSERT_EQ(g_probe.calls, 1u);
	EXPECT_FALSE(g_probe.timestamp.has_value());
	EXPECT_EQ(g_probe.left_at_entry[0], -1);
}

// ---- Delivery deadline ----------------------------------------------------

TEST_F(NodeTimingReqResp, TransitEqualToDeadlineIsOnTime) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.delivery_deadline = Duration::milliseconds(10u);

	ASSERT_EQ(request(opts), Status::Ok);
	clk.advance_ms(10u);
	poll_both();

	EXPECT_EQ(g_probe.calls, 1u);
	EXPECT_EQ(cap.responses, 1u);
	EXPECT_EQ(cap.failures, 0u);
}

TEST_F(NodeTimingReqResp, LateRequestFailsOnClient) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.delivery_deadline = Duration::milliseconds(10u);

	ASSERT_EQ(request(opts), Status::Ok);
	clk.advance_ms(11u);
	poll_both();

	EXPECT_EQ(g_probe.calls, 0u);
	EXPECT_EQ(cap.responses, 0u);
	ASSERT_EQ(cap.failures, 1u);
	EXPECT_EQ(cap.fail_reason, NackReason::timing());
	EXPECT_EQ(client.state().requests.size(), 0u);
	EXPECT_EQ(client.state().inflight.size(), 0u);
}

TEST_F(NodeTimingReqResp, UnsynchronisedServerNacksEvenWithoutDelay) {
	ASSERT_NO_FATAL_FAILURE(connect(false));
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.delivery_deadline = Duration::seconds(10u);

	ASSERT_EQ(request(opts), Status::Ok);
	poll_both();

	EXPECT_EQ(g_probe.calls, 0u);
	EXPECT_EQ(cap.fail_reason, NackReason::timing());
}

TEST_F(NodeTimingReqResp, DeadlineSurvivesMicrosecondWrap) {
	clk.advance_ms(4294967u - clk.now_ms() - 5u); // ~5 ms before now_us() wraps.
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.delivery_deadline = Duration::milliseconds(100u);

	ASSERT_EQ(request(opts), Status::Ok);
	clk.advance_ms(10u);
	poll_both();

	EXPECT_EQ(g_probe.calls, 1u);
}

TEST_F(NodeTimingReqResp, LateBestEffortIsDroppedSilently) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	inject(tr_cli, srv_addr, header(client_id, server_id, 100u, false), timestamp_now(),
	       timing(TimingType::delivery_deadline(), Duration::milliseconds(10u)),
	       request_section(1u));

	clk.advance_ms(11u);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_probe.calls, 0u);
	expect_no_frame(tr_cli);
}

TEST_F(NodeTimingReqResp, RetransmissionOfLateMessageIsNackedAgain) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	const auto ts = timestamp_now();
	const auto dl = timing(TimingType::delivery_deadline(), Duration::milliseconds(10u));
	clk.advance_ms(11u);

	for (int attempt = 0; attempt < 2; ++attempt) {
		send_to_server(100u, ts, dl, request_section(1u));
		ASSERT_EQ(server.poll(), Status::Ok);
		expect_nack(tr_cli, 100u, NackReason::timing());
	}
	EXPECT_EQ(g_probe.calls, 0u);
}

TEST_F(NodeTimingReqResp, LateSectionDropsItselfAndTheRest) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	const auto ts = timestamp_now();
	clk.advance_ms(11u);

	send_to_server(100u, request_section(1u), ts,
	               timing(TimingType::delivery_deadline(), Duration::milliseconds(10u)),
	               request_section(2u), request_section(3u));
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_probe.calls, 1u);
	expect_nack(tr_cli, 100u, NackReason::timing());

	// The first request is still answered, without an ACK for the NACKed message.
	const auto frame = next_frame(tr_cli);
	ASSERT_EQ(frame.size(), 1u);
	ASSERT_EQ(frame[0].type, wire::SectionType::Response);
	EXPECT_EQ(frame[0].data.response.tx_id, TransactionId(1u));
	expect_no_frame(tr_cli);
}

// ---- Malformed timing -----------------------------------------------------

TEST_F(NodeTimingReqResp, DeliveryDeadlineWithoutTimestampIsMalformed) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));

	// Nothing is dispatched, not even the valid section in front.
	send_to_server(100u, request_section(1u),
	               timing(TimingType::delivery_deadline(), Duration::milliseconds(10u)),
	               request_section(2u));
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_probe.calls, 0u);
	expect_nack(tr_cli, 100u, NackReason::malformed());
}

TEST_F(NodeTimingReqResp, DanglingTimingIsMalformed) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));

	send_to_server(100u, request_section(1u), timestamp_now());
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_probe.calls, 0u);
	expect_nack(tr_cli, 100u, NackReason::malformed());
}

TEST_F(NodeTimingReqResp, ReservedTimingTypeIsBadValue) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));

	send_to_server(100u, timing(TimingType(std::uint8_t{ 5u }), Duration::microseconds(1u)),
	               request_section(1u));
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_EQ(g_probe.calls, 0u);
	expect_nack(tr_cli, 100u, NackReason::bad_value());
}

// ---- Execution deadline ---------------------------------------------------

TEST_F(NodeTimingReqResp, ExecutionTimeCountsDownFromHandlerStart) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	g_probe.work_ms = 30u;
	RequestOptions opts{};
	opts.exec_deadline = Duration::milliseconds(100u);

	ASSERT_EQ(request(opts), Status::Ok);
	clk.advance_ms(40u); // Transit does not use up the budget.
	poll_both();

	ASSERT_EQ(g_probe.calls, 1u);
	EXPECT_EQ(g_probe.left_at_entry[0], 100000);
	EXPECT_EQ(g_probe.left_at_exit[0], 70000);
}

TEST_F(NodeTimingReqResp, OverrunClampsToZeroAndIsNotEnforced) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	g_probe.work_ms = 150u;
	RequestOptions opts{};
	opts.exec_deadline = Duration::milliseconds(100u);

	ASSERT_EQ(request(opts), Status::Ok);
	poll_both();

	ASSERT_EQ(g_probe.calls, 1u);
	EXPECT_EQ(g_probe.left_at_exit[0], 0);
	EXPECT_EQ(cap.responses, 1u);
	EXPECT_EQ(cap.status, ResponseStatus::ok());
}

TEST_F(NodeTimingReqResp, ExecutionDeadlineInSeconds) {
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	RequestOptions opts{};
	opts.exec_deadline = Duration::seconds(2u);

	ASSERT_EQ(request(opts), Status::Ok);
	poll_both();

	ASSERT_EQ(g_probe.calls, 1u);
	EXPECT_EQ(g_probe.left_at_entry[0], 2000000);
}

TEST_F(NodeTimingReqResp, LastDuplicateTimingWins) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));

	send_to_server(100u, timing(TimingType::execution_deadline(), Duration::milliseconds(100u)),
	               timing(TimingType::execution_deadline(), Duration::milliseconds(20u)),
	               request_section(1u));
	ASSERT_EQ(server.poll(), Status::Ok);

	ASSERT_EQ(g_probe.calls, 1u);
	EXPECT_EQ(g_probe.left_at_entry[0], 20000);
}

TEST_F(NodeTimingReqResp, EachHandlerInABatchStartsItsOwnBudget) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_client());
	LICOM_DEFINE_MESSAGE_ENDPOINTS(server, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, probe_handler));
	g_probe.work_ms = 30u;
	const auto exec = timing(TimingType::execution_deadline(), Duration::milliseconds(100u));

	send_to_server(100u, exec, request_section(1u), exec, request_section(2u));
	ASSERT_EQ(server.poll(), Status::Ok);

	ASSERT_EQ(g_probe.calls, 2u);
	EXPECT_EQ(g_probe.left_at_entry[0], 100000);
	EXPECT_EQ(g_probe.left_at_entry[1], 100000);
}

// ---- Response: delivery deadline and validity -----------------------------

TEST_F(NodeTimingReqResp, LateResponseIsNotDelivered) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server());
	ASSERT_EQ(request(), Status::Ok);
	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();
	inject(tr_srv, cli_addr, header(server_id, client_id, 1u, false), timestamp_now(),
	       timing(TimingType::delivery_deadline(), Duration::milliseconds(10u)), resp);

	clk.advance_ms(11u);
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_EQ(cap.responses, 0u);
	EXPECT_EQ(client.state().requests.size(), 1u); // Left to the request timeout.
}

TEST_F(NodeTimingReqResp, ValidityCountsFromTimestamp) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server());
	ASSERT_EQ(request(), Status::Ok);
	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();
	inject(tr_srv, cli_addr, header(server_id, client_id, 1u, false), timestamp_now(),
	       timing(TimingType::validity(), Duration::milliseconds(100u)), resp);

	clk.advance_ms(30u);
	ASSERT_EQ(client.poll(), Status::Ok);

	ASSERT_EQ(cap.responses, 1u);
	EXPECT_EQ(us(cap.modifiers.get_validity_time_left()), 70000);
}

TEST_F(NodeTimingReqResp, ValidityWithoutTimestampCountsFromReception) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server());
	ASSERT_EQ(request(), Status::Ok);
	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();
	inject(tr_srv, cli_addr, header(server_id, client_id, 1u, false),
	       timing(TimingType::validity(), Duration::milliseconds(100u)), resp);

	clk.advance_ms(30u);
	ASSERT_EQ(client.poll(), Status::Ok);

	ASSERT_EQ(cap.responses, 1u);
	EXPECT_EQ(us(cap.modifiers.get_validity_time_left()), 100000);
	clk.advance_ms(20u);
	EXPECT_EQ(us(cap.modifiers.get_validity_time_left()), 80000);
}

TEST_F(NodeTimingReqResp, ValidityIgnoresTimestampWhenUnsynchronised) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server(false));
	ASSERT_EQ(request(), Status::Ok);
	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();
	inject(tr_srv, cli_addr, header(server_id, client_id, 1u, false), timestamp_now(),
	       timing(TimingType::validity(), Duration::milliseconds(100u)), resp);

	clk.advance_ms(30u);
	ASSERT_EQ(client.poll(), Status::Ok);

	ASSERT_EQ(cap.responses, 1u);
	EXPECT_EQ(us(cap.modifiers.get_validity_time_left()), 100000);
}

TEST_F(NodeTimingReqResp, ExpiredResponseIsStillDelivered) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_server());
	ASSERT_EQ(request(), Status::Ok);
	wire::ResponseSection resp{};
	resp.srv = ApplicationService::message();
	resp.tx_id = sent_tx;
	resp.status = ResponseStatus::ok();
	inject(tr_srv, cli_addr, header(server_id, client_id, 1u, false), timestamp_now(),
	       timing(TimingType::validity(), Duration::milliseconds(10u)), resp);

	clk.advance_ms(30u);
	ASSERT_EQ(client.poll(), Status::Ok);

	ASSERT_EQ(cap.responses, 1u);
	EXPECT_EQ(us(cap.modifiers.get_validity_time_left()), 0);
}

// ===========================================================================
// Publish/Subscribe: client publishes, server subscribes.
// ===========================================================================

namespace {
	constexpr std::uint16_t kTopicA = 1u;
	constexpr std::uint16_t kTopicB = 2u;

	struct Sample {
		TopicId topic{};
		std::optional<std::uint32_t> timestamp;
		std::int64_t validity_left = -1;
		bool has_update_deadline = false;
	};

	std::vector<Sample> g_samples;

	void sample_handler(Bytes, const PublishRxContext& ctx) {
		g_samples.push_back({ ctx.topic, ctx.modifiers.timestamp_us(),
		                      us(ctx.modifiers.get_validity_time_left()),
		                      ctx.modifiers.has_modifier(TimingType::update_deadline()) });
	}

	struct Misses {
		std::uint32_t count = 0u;
		TopicId topic{};
		NodeId sender{};

		static void on_miss(TopicId topic, NodeId sender, void* ctx) {
			auto* self = static_cast<Misses*>(ctx);
			++self->count;
			self->topic = topic;
			self->sender = sender;
		}
	};

	class NodeTimingPubSub : public NodeTimingReqResp {
	protected:
		Misses misses;

		void SetUp() override {
			NodeTimingReqResp::SetUp();
			g_samples.clear();
		}

		void subscribe() {
			LICOM_DEFINE_TOPIC_ENDPOINTS(server, LICOM_DEFINE_TOPIC_ENDPOINT(kTopicA, sample_handler),
			                             LICOM_DEFINE_TOPIC_ENDPOINT(kTopicB, sample_handler));
			server.set_deadline_miss_handler(&Misses::on_miss, &misses);
			ASSERT_EQ(server.subscribe_topics(), Status::Ok);
		}

		void connect_pubsub() {
			ASSERT_NO_FATAL_FAILURE(connect());
			ASSERT_NO_FATAL_FAILURE(subscribe());
			ASSERT_EQ(client.poll(), Status::Ok); // Consume SUBSCRIBE.
			ASSERT_EQ(server.poll(), Status::Ok); // Discard its own looped-back copy.
		}

		// Hand-driven publisher; the server's SUBSCRIBE is discarded.
		void connect_fake_publisher() {
			ASSERT_NO_FATAL_FAILURE(connect_fake_client());
			ASSERT_NO_FATAL_FAILURE(subscribe());
			state::LinkAddress src{};
			while (tr_cli.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len,
			                      src) == Status::Ok) {}
		}

		void publish(const PublishOptions& opts, std::uint16_t topic = kTopicA) {
			ASSERT_EQ(client.publish(TopicId(topic), Bytes{}, opts), Status::Ok);
			ASSERT_EQ(server.poll(), Status::Ok);
		}

		static PublishOptions with_update_deadline(std::uint32_t ms) {
			PublishOptions opts{};
			opts.update_deadline = Duration::milliseconds(ms);
			return opts;
		}

		static wire::PublishSection publish_section(std::uint16_t topic) {
			wire::PublishSection pub{};
			pub.topic_id = TopicId(topic);
			return pub;
		}

		void advance_server(std::uint32_t ms) {
			clk.advance_ms(ms);
			server.tick();
		}
	};

} // namespace

// ---- Sending and delivery -------------------------------------------------

TEST_F(NodeTimingPubSub, PublishCarriesTimingBeforePublish) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	clk.advance_ms(5u);
	PublishOptions opts{};
	opts.delivery_deadline = Duration::milliseconds(10u);
	opts.update_deadline = Duration::milliseconds(20u);
	opts.validity = Duration::seconds(1u);
	const std::uint32_t sent_at = now_us();
	ASSERT_EQ(client.publish(TopicId(kTopicA), Bytes{}, opts), Status::Ok);

	const auto frame = next_frame(tr_srv);
	ASSERT_EQ(frame.size(), 5u);
	const TimingType kinds[] = { TimingType::timestamp(), TimingType::delivery_deadline(),
		                         TimingType::update_deadline(), TimingType::validity() };
	const std::uint32_t times[] = { sent_at, 10000u, 20000u, 1u };
	for (std::size_t i = 0u; i < 4u; ++i) {
		ASSERT_EQ(frame[i].type, wire::SectionType::Timing);
		EXPECT_EQ(frame[i].data.timing.ttype.raw(), kinds[i].raw());
		EXPECT_EQ(frame[i].data.timing.time, times[i]);
		EXPECT_EQ(frame[i].data.timing.time_in_seconds, i == 3u);
	}
	EXPECT_EQ(frame[4].type, wire::SectionType::Publish);
}

TEST_F(NodeTimingPubSub, ValidityAloneAddsNoTimestamp) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	PublishOptions opts{};
	opts.validity = Duration::milliseconds(100u);

	ASSERT_NO_FATAL_FAILURE(publish(opts));

	ASSERT_EQ(g_samples.size(), 1u);
	EXPECT_FALSE(g_samples[0].timestamp.has_value());
	EXPECT_EQ(g_samples[0].validity_left, 100000);
}

TEST_F(NodeTimingPubSub, LatePublishIsDroppedWithoutNack) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	PublishOptions opts{};
	opts.delivery_deadline = Duration::milliseconds(10u);
	ASSERT_EQ(client.publish(TopicId(kTopicA), Bytes{}, opts), Status::Ok);

	clk.advance_ms(11u);
	ASSERT_EQ(server.poll(), Status::Ok);

	EXPECT_TRUE(g_samples.empty());
	expect_no_frame(tr_cli);
}

TEST_F(NodeTimingPubSub, PublishMultipleTimesEverySample) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	const std::array<PublishItem, 2u> items{ PublishItem{ TopicId(kTopicA), Bytes{} },
		                                     PublishItem{ TopicId(kTopicB), Bytes{} } };

	ASSERT_EQ(client.publish_multiple(helpers::Span<const PublishItem>(items.data(), items.size()),
	                                  with_update_deadline(100u)),
	          Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);

	ASSERT_EQ(g_samples.size(), 2u);
	EXPECT_TRUE(g_samples[0].has_update_deadline);
	EXPECT_TRUE(g_samples[1].has_update_deadline);
}

TEST_F(NodeTimingPubSub, LatePublishDropsItselfAndTheRest) {
	ASSERT_NO_FATAL_FAILURE(connect_fake_publisher());
	const auto ts = timestamp_now();
	clk.advance_ms(11u);

	send_to_server(100u, publish_section(kTopicA), ts,
	               timing(TimingType::delivery_deadline(), Duration::milliseconds(10u)),
	               publish_section(kTopicB), publish_section(kTopicA));
	ASSERT_EQ(server.poll(), Status::Ok);

	ASSERT_EQ(g_samples.size(), 1u);
	EXPECT_EQ(g_samples[0].topic, TopicId(kTopicA));
	expect_nack(tr_cli, 100u, NackReason::timing());
	expect_no_frame(tr_cli);
}

// ---- Update deadline ------------------------------------------------------

TEST_F(NodeTimingPubSub, MissIsReportedOnce) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	advance_server(100u);
	EXPECT_EQ(misses.count, 0u);
	advance_server(1u);
	ASSERT_EQ(misses.count, 1u);
	EXPECT_EQ(misses.topic, TopicId(kTopicA));
	EXPECT_EQ(misses.sender, client_id);
	advance_server(500u);
	EXPECT_EQ(misses.count, 1u);
}

TEST_F(NodeTimingPubSub, NextSampleInTimeRearms) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));
	advance_server(80u);
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	advance_server(80u);
	EXPECT_EQ(misses.count, 0u);
	advance_server(21u);
	EXPECT_EQ(misses.count, 1u);
}

TEST_F(NodeTimingPubSub, SampleWithoutDeadlineStopsSupervision) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));
	ASSERT_NO_FATAL_FAILURE(publish(PublishOptions{}));

	advance_server(500u);
	EXPECT_EQ(misses.count, 0u);
}

TEST_F(NodeTimingPubSub, LateSampleSeenBeforeTickIsStillAMiss) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	clk.advance_ms(150u); // No tick in between.
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	EXPECT_EQ(misses.count, 1u);
}

TEST_F(NodeTimingPubSub, DroppedSampleDoesNotRefresh) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));
	advance_server(50u);

	PublishOptions late = with_update_deadline(100u);
	late.timestamp_us = now_us() - 20000u;
	late.delivery_deadline = Duration::milliseconds(10u);
	ASSERT_NO_FATAL_FAILURE(publish(late));
	ASSERT_EQ(g_samples.size(), 1u);

	advance_server(51u);
	EXPECT_EQ(misses.count, 1u);
}

TEST_F(NodeTimingPubSub, TopicsAreSupervisedSeparately) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u), kTopicA));
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(300u), kTopicB));

	advance_server(101u);
	ASSERT_EQ(misses.count, 1u);
	EXPECT_EQ(misses.topic, TopicId(kTopicA));
	advance_server(200u);
	ASSERT_EQ(misses.count, 2u);
	EXPECT_EQ(misses.topic, TopicId(kTopicB));
}

TEST_F(NodeTimingPubSub, UnsubscribeStopsSupervision) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	ASSERT_EQ(server.unsubscribe(TopicId(kTopicA)), Status::Ok);
	advance_server(500u);
	EXPECT_EQ(misses.count, 0u);
}

TEST_F(NodeTimingPubSub, PublisherLeavingStopsSupervision) {
	ASSERT_NO_FATAL_FAILURE(connect_pubsub());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(100u)));

	ASSERT_EQ(client.leave(), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	advance_server(500u);
	EXPECT_EQ(misses.count, 0u);
}

// ===========================================================================
// Local update deadlines on table entries.
// ===========================================================================

namespace {
	std::vector<state::DeadlineViolation> g_violations;

	void violation_handler(TopicId, NodeId, state::DeadlineViolation violation, void*) {
		g_violations.push_back(violation);
	}

	class NodeTimingPubSubLocalDeadline : public NodeTimingPubSub {
	protected:
		// Topic A with a 100 ms local deadline.
		void connect_supervised() {
			g_violations.clear();
			ASSERT_NO_FATAL_FAILURE(connect());
			LICOM_DEFINE_TOPIC_ENDPOINTS(
				server, LICOM_DEFINE_TOPIC_ENDPOINT_WITH_DEADLINE(kTopicA, sample_handler, 100u,
			                                                violation_handler));
			server.set_deadline_miss_handler(&Misses::on_miss, &misses);
			ASSERT_EQ(server.subscribe_topics(), Status::Ok);
			poll_both();
			ASSERT_EQ(server.poll(), Status::Ok);
		}
	};

	using Violations = std::vector<state::DeadlineViolation>;
	constexpr auto kLocal = state::DeadlineViolation::Local;
	constexpr auto kPublisher = state::DeadlineViolation::Publisher;

} // namespace

TEST_F(NodeTimingPubSubLocalDeadline, StartsAtFirstSampleAndReportsOnce) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	advance_server(500u);
	EXPECT_TRUE(g_violations.empty());

	ASSERT_NO_FATAL_FAILURE(publish(PublishOptions{}));
	advance_server(100u);
	EXPECT_TRUE(g_violations.empty());
	advance_server(1u);
	advance_server(500u);
	EXPECT_EQ(g_violations, Violations{ kLocal });
}

TEST_F(NodeTimingPubSubLocalDeadline, SamplesInTimeKeepItQuiet) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	for (int i = 0; i < 5; ++i) {
		ASSERT_NO_FATAL_FAILURE(publish(PublishOptions{}));
		advance_server(80u);
	}
	EXPECT_TRUE(g_violations.empty());
}

TEST_F(NodeTimingPubSubLocalDeadline, ShorterPublisherDeadlineFiresFirst) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(50u)));

	advance_server(51u);
	EXPECT_EQ(g_violations, Violations{ kPublisher });
	advance_server(50u);
	EXPECT_EQ(g_violations, (Violations{ kPublisher, kLocal }));
	EXPECT_EQ(misses.count, 0u); // The table handler replaces the fallback.
}

TEST_F(NodeTimingPubSubLocalDeadline, ShorterLocalDeadlineFiresFirst) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(300u)));

	advance_server(101u);
	EXPECT_EQ(g_violations, Violations{ kLocal });
	advance_server(200u);
	EXPECT_EQ(g_violations, (Violations{ kLocal, kPublisher }));
}

TEST_F(NodeTimingPubSubLocalDeadline, SurvivesPublisherLeaving) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	ASSERT_NO_FATAL_FAILURE(publish(with_update_deadline(50u)));

	ASSERT_EQ(client.leave(), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	advance_server(101u);

	EXPECT_EQ(g_violations, Violations{ kLocal });
}

TEST_F(NodeTimingPubSubLocalDeadline, UnsubscribeStopsIt) {
	ASSERT_NO_FATAL_FAILURE(connect_supervised());
	ASSERT_NO_FATAL_FAILURE(publish(PublishOptions{}));

	ASSERT_EQ(server.unsubscribe(TopicId(kTopicA)), Status::Ok);
	advance_server(500u);
	EXPECT_TRUE(g_violations.empty());
}


// ===========================================================================
// Combined scenario: local and publisher deadlines, two publishers.
// ===========================================================================

namespace {
	struct Violation {
		std::uint32_t at_ms; // Relative to the start of the scenario.
		NodeId sender;
		state::DeadlineViolation kind;

		bool operator==(const Violation& o) const {
			return at_ms == o.at_ms && sender == o.sender && kind == o.kind;
		}
	};

	std::ostream& operator<<(std::ostream& os, const Violation& v) {
		return os << "{t=" << v.at_ms << ", sender=" << v.sender.raw() << ", "
		          << (v.kind == kLocal ? "Local" : "Publisher") << "}";
	}

	struct ViolationLog {
		SimClock* clk = nullptr;
		std::uint32_t start_ms = 0u;
		std::vector<Violation> entries;
	};

	ViolationLog g_log;

	void logging_violation_handler(TopicId, NodeId sender, state::DeadlineViolation kind, void*) {
		g_log.entries.push_back(
			{ static_cast<std::uint32_t>(g_log.clk->now_ms() - g_log.start_ms), sender, kind });
	}
} // namespace

TEST_F(NodeTimingPubSubLocalDeadline, CombinedTimelineWithTwoPublishers) {
	const NodeId a = client_id;
	const NodeId b{ 30u };
	SimStorage st_b;
	SimTransport& tr_b = net.add_node(SimNetwork::make_addr(3u));
	licom::Node publisher_b{ tr_b, clk, st_b, rng };

	// Subscriber with a 100 ms local deadline on topic A.
	ASSERT_NO_FATAL_FAILURE(connect());
	LICOM_DEFINE_TOPIC_ENDPOINTS(server,
	                             LICOM_DEFINE_TOPIC_ENDPOINT_WITH_DEADLINE(kTopicA, sample_handler, 100u,
	                                                                 logging_violation_handler));
	server.set_deadline_miss_handler(&Misses::on_miss, &misses);
	ASSERT_EQ(server.subscribe_topics(), Status::Ok);
	ASSERT_EQ(publisher_b.init(make_cfg(b, true)), Status::Ok);
	ASSERT_EQ(publisher_b.advertise(60u), Status::Ok);
	poll_both();
	ASSERT_EQ(server.poll(), Status::Ok);

	g_log = ViolationLog{ &clk, static_cast<std::uint32_t>(clk.now_ms()), {} };

	// Ticks every millisecond, so that each violation is logged at its exact time.
	std::uint32_t t = 0u;
	const auto run_until = [&](std::uint32_t target) {
		for (; t < target; ++t) {
			advance_server(1u);
		}
	};
	const auto send = [&](licom::Node& from, const PublishOptions& opts) {
		ASSERT_EQ(from.publish(TopicId(kTopicA), Bytes{}, opts), Status::Ok);
		ASSERT_EQ(server.poll(), Status::Ok);
	};

	// A promises 50 ms. B promises 200 ms, which must not satisfy A's promise.
	send(client, with_update_deadline(50u));
	run_until(30u);
	send(publisher_b, with_update_deadline(200u));
	run_until(60u); // A broke its promise at 51; topic still fresh thanks to B.

	// A sample without a promise refreshes only the local deadline.
	send(client, PublishOptions{});
	run_until(150u);
	send(client, with_update_deadline(40u));

	// A late sample is dropped: it must refresh neither deadline.
	run_until(170u);
	PublishOptions late = with_update_deadline(500u);
	late.timestamp_us = now_us() - 20000u;
	late.delivery_deadline = Duration::milliseconds(10u);
	send(client, late);

	// A misses at 191, B at 231, and at 251 nobody has delivered for 100 ms.
	run_until(400u);

	// Both deadlines re-arm. B then leaves: its promise is void, our need is not.
	send(publisher_b, with_update_deadline(30u));
	run_until(410u);
	ASSERT_EQ(publisher_b.leave(), Status::Ok);
	ASSERT_EQ(server.poll(), Status::Ok);
	run_until(700u);

	const std::vector<Violation> expected{
		{ 51u, a, kPublisher }, { 191u, a, kPublisher }, { 231u, b, kPublisher },
		{ 251u, a, kLocal },    { 501u, b, kLocal },
	};
	EXPECT_EQ(g_log.entries, expected);
	EXPECT_EQ(g_samples.size(), 5u); // Everything except the late one.
	EXPECT_EQ(misses.count, 0u);     // The table handler took every publisher miss.
}

#endif // LICOM_ENABLE_TIMING
