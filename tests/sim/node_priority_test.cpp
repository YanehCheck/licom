#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <functional>
#include <vector>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/wire/message.hpp"
#include "sim/sim_clock.hpp"
#include "sim/sim_network.hpp"
#include "sim/sim_random.hpp"
#include "sim/sim_storage.hpp"
#include "sim/node_test_helpers.hpp"

namespace {
	using namespace licom;
	using namespace licom::sim;
	using namespace licom::test;
	using namespace licom::types;

	using Bytes = helpers::Span<const std::uint8_t>;

	constexpr std::size_t kReserved = config::kRxEvictOnFull ? config::kRxRealtimeReserved : 0u;
	constexpr std::size_t kOrdinary =
		config::kRxQueueSlots > kReserved ? config::kRxQueueSlots - kReserved : 0u;
	constexpr int kLeft = -1;

	const Priority kLow{ 1u };
	const Priority kNormal{ 3u };
	const Priority kHigh{ 5u };
	const Priority kRt{ 7u };

	NodeConfig quiet(NodeId id) {
		NodeConfig cfg = make_quiet_cfg(id);
		cfg.advertisement_ttl_s = 0u;
		return cfg;
	}

	ResponseStatus echo(Bytes payload, helpers::Span<std::uint8_t> out,
	                    std::size_t& out_len, const RequestRxContext&) {
		out_len = std::min(payload.size(), out.size());
		std::copy_n(payload.begin(), out_len, out.begin());
		return ResponseStatus::ok();
	}

	class NodePriority : public ::testing::Test {
	protected:
		const NodeId rx_id{ 10u };
		const NodeId peer_id{ 20u };
		const NodeId other_id{ 30u };
		const TopicId topic{ 5u };

		SimClock clk;
		SimRandom rng{ 1u };
		SimNetwork net{ &clk, &rng };
		SimStorage st_rx;

		const state::LinkAddress rx_addr = SimNetwork::make_addr(1u);
		const state::LinkAddress peer_addr = SimNetwork::make_addr(2u);
		const state::LinkAddress other_addr = SimNetwork::make_addr(3u);
		SimTransport& tr_rx = net.add_node(rx_addr);
		SimTransport& tr_peer = net.add_node(peer_addr);
		SimTransport& tr_other = net.add_node(other_addr);

		licom::Node rx{ tr_rx, clk, st_rx, rng };

		std::vector<int> log;
		std::function<void(int)> on_delivery;
		int restarts = 0;
		int misses = 0;

		void SetUp() override {
			REQUIRE_CONFIG(config::kRxQueueSlots >= 4u);
			REQUIRE_CONFIG(config::kRxIngestLimit >= 2u * config::kRxQueueSlots);
			REQUIRE_CONFIG(config::kPriorityLevels >= 2u);
			start();
		}

		void start(bool clock_synchronized = false) {
			NodeConfig cfg = quiet(rx_id);
#if LICOM_ENABLE_TIMING
			cfg.clock_synchronized = clock_synchronized;
#else
			(void) clock_synchronized;
#endif
			ASSERT_EQ(rx.init(cfg), Status::Ok);
			rx.set_publish_handler(&NodePriority::on_publish, this);
			rx.set_peer_event_handler(&NodePriority::on_peer, this);
			ASSERT_EQ(rx.subscribe(topic), Status::Ok);
			add_peer(peer_id, peer_addr);
			add_peer(other_id, other_addr);
			(void) read_acks(tr_peer);
			(void) read_acks(tr_other);
		}

		void add_peer(NodeId id, const state::LinkAddress& addr, std::uint32_t ttl_ms = 600000u) {
			ASSERT_NE(rx.state().peers.upsert(id, addr, RestartEpoch(1u), {}, ttl_ms, clk.now_ms(),
			                                  false, {}),
			          nullptr);
		}

		static void on_publish(Bytes payload, const PublishRxContext& ctx) {
			auto* self = static_cast<NodePriority*>(ctx.user_ctx);
			const int tag = payload.size() > 0u ? static_cast<int>(*payload.begin()) : 0;
			self->log.push_back(tag);
			if (self->on_delivery) {
				self->on_delivery(tag);
			}
		}

		static void on_peer(NodeId, PeerEvent event, void* ctx) {
			auto* self = static_cast<NodePriority*>(ctx);
			if (event == PeerEvent::Left) {
				self->log.push_back(kLeft);
			}
			if (event == PeerEvent::Restarted) {
				++self->restarts;
			}
		}

		struct Msg {
			std::uint16_t seq = 1u;
			Priority prio = Priority::default_value();
			bool reliable = false;
			std::uint8_t epoch = 1u;
			bool from_other = false;
		};

		template <typename Section>
		static void append(wire::MessageBuilder& mb, const Section& section) {
			EXPECT_EQ(mb.write_section(section), Status::Ok);
		}

		template <typename... Sections> void send(const Msg& m, const Sections&... sections) {
			std::array<std::uint8_t, 128u> buf{};
			wire::MessageBuilder mb(helpers::Span<std::uint8_t>(buf.data(), buf.size()));
			wire::CommonHeader hdr{};
			hdr.sender = m.from_other ? other_id : peer_id;
			hdr.destination = rx_id;
			hdr.sequence = SequenceNumber(m.seq);
			hdr.epoch = RestartEpoch(m.epoch);
			hdr.priority = m.prio;
			hdr.ack_requested = m.reliable;
			ASSERT_EQ(mb.write_header(hdr), Status::Ok);
			(append(mb, sections), ...);
			SimTransport& from = m.from_other ? tr_other : tr_peer;
			ASSERT_EQ(from.send_unicast(rx_addr, mb.written(), m.prio), Status::Ok);
		}

		wire::PublishSection pub_section(const std::uint8_t& tag) const {
			wire::PublishSection pub{};
			pub.topic_id = topic;
			pub.payload = Bytes(&tag, 1u);
			return pub;
		}

		void publish(const Msg& m, int tag) {
			const auto byte = static_cast<std::uint8_t>(tag);
			send(m, pub_section(byte));
		}

		/** Sends messages tagged and numbered first..first+count-1 with the same settings. */
		void publish_range(int first, std::size_t count, Priority prio, bool reliable = false) {
			for (std::size_t i = 0u; i < count; ++i) {
				const int tag = first + static_cast<int>(i);
				publish({ static_cast<std::uint16_t>(tag), prio, reliable }, tag);
			}
		}

		static std::vector<int> range(int first, std::size_t count) {
			std::vector<int> out;
			for (std::size_t i = 0u; i < count; ++i) {
				out.push_back(first + static_cast<int>(i));
			}
			return out;
		}

		/** Polls often enough to empty the queue even with a dispatch budget. */
		void drain() {
			licom::test::drain(rx, 4u * config::kRxQueueSlots + 4u);
		}
	};

} // namespace

TEST(NodePriorityConfig, AdvertisesOnlyTheLevelsItSchedules) {
	SimClock clk;
	SimRandom rng{ 1u };
	SimNetwork net{ &clk, &rng };
	SimStorage st;
	auto& tr = net.add_node(SimNetwork::make_addr(1u));
	licom::Node node(tr, clk, st, rng);
	NodeConfig cfg = quiet(NodeId(10u));
	cfg.capabilities.plvl = 3u; // Overridden by init().

	ASSERT_EQ(node.init(cfg), Status::Ok);

	const auto expected =
		static_cast<std::uint8_t>(is_true(config::kRxQueueSlots > 0u) ? Priority::own_plvl() : 0u);
	EXPECT_EQ(node.state().self_caps.plvl, expected);
}

TEST_F(NodePriority, DispatchesByLevelThenFifo) {
	REQUIRE_CONFIG(config::kSchedBurstLimit == 0u);
	const std::array<std::uint8_t, 8u> prios{ 1u, 7u, 3u, 5u, 7u, 1u, 3u, 0u };
	const std::size_t count = std::min(prios.size(), kOrdinary);
	std::vector<int> expected = range(0, count);
	for (std::size_t i = 0u; i < count; ++i) {
		publish({ static_cast<std::uint16_t>(i + 1u), Priority(prios[i]) }, static_cast<int>(i));
	}
	std::stable_sort(expected.begin(), expected.end(), [&](int a, int b) {
		return Priority(prios[static_cast<std::size_t>(a)]).local_index() >
		       Priority(prios[static_cast<std::size_t>(b)]).local_index();
	});

	drain();

	EXPECT_EQ(log, expected);
}

TEST_F(NodePriority, PublishBetweenRealNodesIsReordered) {
	SimStorage st_pub;
	auto& tr_pub = net.add_node(SimNetwork::make_addr(4u));
	licom::Node publisher(tr_pub, clk, st_pub, rng);
	ASSERT_EQ(publisher.init(quiet(NodeId(40u))), Status::Ok);
	ASSERT_EQ(publisher.advertise(60u), Status::Ok);
	ASSERT_EQ(rx.advertise(60u), Status::Ok);
	ASSERT_EQ(publisher.poll(), Status::Ok);
	drain();

	const std::uint8_t first = 1u;
	const std::uint8_t second = 2u;
	PublishOptions opts{};
	opts.prio = kNormal;
	ASSERT_EQ(publisher.publish(topic, Bytes(&first, 1u), opts), Status::Ok);
	opts.prio = kRt;
	ASSERT_EQ(publisher.publish(topic, Bytes(&second, 1u), opts), Status::Ok);
	drain();

	EXPECT_EQ(log, (std::vector<int>{ 2, 1 }));
}

TEST_F(NodePriority, RequestAndResponsePassThroughBothQueues) {
	SimStorage st_cli;
	auto& tr_cli = net.add_node(SimNetwork::make_addr(4u));
	licom::Node client(tr_cli, clk, st_cli, rng);
	ASSERT_EQ(client.init(quiet(NodeId(40u))), Status::Ok);
	ASSERT_EQ(client.advertise(60u), Status::Ok);
	ASSERT_EQ(rx.advertise(60u), Status::Ok);
	ASSERT_EQ(client.poll(), Status::Ok);
	drain();
	LICOM_DEFINE_MESSAGE_ENDPOINTS(rx, LICOM_DEFINE_MESSAGE_ENDPOINT(1u, echo));
	bool answered = false;
	const auto on_response = [](ResponseStatus, Bytes,
	                            const ResponseRxContext& ctx) { *static_cast<bool*>(ctx.user_ctx) = true; };
	RequestOptions opts{};
	opts.user_ctx = &answered;
	ASSERT_EQ(client.request(rx_id, EndpointId(1u), Bytes{}, on_response, nullptr, opts),
	          Status::Ok);
	drain();
	ASSERT_EQ(client.poll(), Status::Ok);

	EXPECT_TRUE(answered);
	EXPECT_EQ(client.state().inflight.size(), 0u);
}

TEST_F(NodePriority, BatchedSectionsKeepWireOrder) {
	const std::uint8_t a = 1u;
	const std::uint8_t b = 2u;
	send({ 1u, kNormal }, pub_section(a), pub_section(b));

	drain();

	EXPECT_EQ(log, (std::vector<int>{ 1, 2 }));
}

TEST_F(NodePriority, ReliableMessageIsAckedAfterDispatch) {
	std::size_t replies_at_delivery = 99u;
	on_delivery = [&](int) { replies_at_delivery = tr_peer.pending_rx(); };
	publish({ 1u, kNormal, true }, 1);

	drain();

	EXPECT_EQ(replies_at_delivery, 0u);
	const auto acks = read_acks(tr_peer);
	ASSERT_EQ(acks.size(), 1u);
	EXPECT_FALSE(acks[0].nack);
	EXPECT_EQ(acks[0].seq, static_cast<std::uint16_t>(1u));
}

TEST_F(NodePriority, RealtimeArrivingDuringDispatchOvertakesBacklog) {
	on_delivery = [&](int tag) {
		if (tag == 1) {
			publish({ 3u, kRt }, 9);
		}
	};
	publish({ 1u, kNormal }, 1);
	publish({ 2u, kNormal }, 2);

	drain();

	EXPECT_EQ(log, (std::vector<int>{ 1, 9, 2 }));
}

TEST_F(NodePriority, PollFromCallbackDoesNotRecurse) {
	std::size_t delivered_inside = 0u;
	on_delivery = [&](int tag) {
		if (tag == 1) {
			EXPECT_EQ(rx.poll(), Status::Ok);
			delivered_inside = log.size();
		}
	};
	publish({ 1u, kNormal }, 1);
	publish({ 2u, kNormal }, 2);

	drain();

	EXPECT_EQ(delivered_inside, 1u);
	EXPECT_EQ(log, (std::vector<int>{ 1, 2 }));
}


TEST_F(NodePriority, AckOnlyMessageSkipsTheQueue) {
	TransactionId tx{};
	RequestOptions opts{};
	opts.out_tx_id = &tx;
	ASSERT_EQ(rx.request(peer_id, EndpointId(1u), Bytes{}, nullptr, nullptr, opts),
	          Status::Ok);
	const auto* req = rx.state().requests.find(peer_id, tx.raw());
	ASSERT_NE(req, nullptr);
	wire::AckSection ack{};
	ack.nack = false;
	ack.reason = NackReason::unspecified();
	ack.seq = req->seq;
	std::size_t inflight_at_delivery = 99u;
	on_delivery = [&](int) { inflight_at_delivery = rx.state().inflight.size(); };

	publish({ 1u, kRt }, 1);
	send({ 2u, Priority::lowest() }, ack); // Behind, and lower than, the publication.
	drain();

	EXPECT_EQ(inflight_at_delivery, is_true(config::kRxImmediateControl) ? 0u : 1u);
	EXPECT_EQ(rx.state().inflight.size(), 0u);
}

TEST_F(NodePriority, DuplicateOfQueuedReliableMessageIsIgnored) {
	publish({ 1u, kNormal, true }, 1);
	publish({ 1u, kNormal, true }, 1);
	drain();
	EXPECT_EQ(log, (std::vector<int>{ 1 }));
	EXPECT_EQ(read_acks(tr_peer).size(), 1u);

	publish({ 1u, kNormal, true }, 1); // Retransmission after dispatch: ACK again.
	drain();

	EXPECT_EQ(log.size(), 1u);
	EXPECT_EQ(read_acks(tr_peer).size(), 1u);
}

TEST_F(NodePriority, OvertakenLowPriorityMessageIsNotStale) {
	publish({ 1u, kNormal }, 1);
	publish({ 100u, kRt }, 2); // More than the 32-entry window ahead.

	drain();

	EXPECT_EQ(log, (std::vector<int>{ 2, 1 }));
}

TEST_F(NodePriority, HoldLeavesExcessInTransportAndLosesNothing) {
	REQUIRE_CONFIG(!config::kRxEvictOnFull);
	std::size_t waiting_at_first = 99u;
	on_delivery = [&](int tag) {
		if (tag == 1) {
			waiting_at_first = tr_rx.pending_rx();
		}
	};
	publish_range(1, config::kRxQueueSlots + 3u, kNormal, true);

	drain();

	EXPECT_EQ(waiting_at_first, 3u);
	EXPECT_EQ(log, range(1, config::kRxQueueSlots + 3u));
	const auto acks = read_acks(tr_peer);
	EXPECT_EQ(acks.size(), config::kRxQueueSlots + 3u);
	EXPECT_TRUE(std::none_of(acks.begin(), acks.end(), [](const AckSeen& a) { return a.nack; }));
}

TEST_F(NodePriority, HoldMakesRealtimeWaitForOneFreeSlot) {
	REQUIRE_CONFIG(!config::kRxEvictOnFull);
	publish_range(1, config::kRxQueueSlots, kNormal);
	publish({ 100u, kRt }, 100);

	drain();

	ASSERT_EQ(log.size(), config::kRxQueueSlots + 1u);
	EXPECT_EQ(log[0], 1);
	EXPECT_EQ(log[1], 100);
}

TEST_F(NodePriority, FullQueueNacksReliableAndAcceptsItsRetransmission) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	const int extra = static_cast<int>(kOrdinary) + 1;
	publish_range(1, kOrdinary + 1u, kNormal, true);
	drain();

	EXPECT_EQ(log, range(1, kOrdinary));
	const auto acks = read_acks(tr_peer);
	ASSERT_EQ(acks.size(), kOrdinary + 1u);
	EXPECT_TRUE(acks[0].nack); // Sent on reception, before any dispatch.
	EXPECT_EQ(acks[0].seq, static_cast<std::uint16_t>(extra));
	EXPECT_EQ(acks[0].reason, NackReason::no_resources());

	publish_range(extra, 1u, kNormal, true);
	drain();

	EXPECT_EQ(log, range(1, kOrdinary + 1u));
	const auto retry = read_acks(tr_peer);
	ASSERT_EQ(retry.size(), 1u);
	EXPECT_FALSE(retry[0].nack);
}

TEST_F(NodePriority, FullQueueDropsBestEffortSilently) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	publish_range(1, kOrdinary + 2u, kNormal);

	drain();

	EXPECT_EQ(log, range(1, kOrdinary));
	EXPECT_TRUE(read_acks(tr_peer).empty());
}

TEST_F(NodePriority, HigherLevelEvictsNewestLowestBestEffort) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	REQUIRE_CONFIG(config::kPriorityLevels >= 4u);
	REQUIRE_CONFIG(config::kSchedBurstLimit == 0u);
	publish_range(1, kOrdinary, kLow);
	publish({ 100u, kHigh }, 100);

	drain();

	std::vector<int> expected{ 100 };
	const auto survivors = range(1, kOrdinary - 1u);
	expected.insert(expected.end(), survivors.begin(), survivors.end());
	EXPECT_EQ(log, expected);
}

TEST_F(NodePriority, ReliableMessagesAreNeverEvicted) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	REQUIRE_CONFIG(config::kPriorityLevels >= 4u);
	publish_range(1, kOrdinary, kLow, true);
	publish({ 100u, kHigh }, 100);

	drain();

	EXPECT_EQ(log, range(1, kOrdinary));
}

TEST_F(NodePriority, ReservedSlotsAcceptRealtimeOnly) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	REQUIRE_CONFIG(config::kRxRealtimeReserved > 0u);
	publish_range(1, kOrdinary, kNormal, true);
	publish_range(100, kReserved, kRt, true);
	publish({ 200u, kRt, true }, 200); // Full, and nothing is evictable.

	drain();

	std::vector<int> expected = range(100, kReserved);
	const auto ordinary = range(1, kOrdinary);
	expected.insert(expected.end(), ordinary.begin(), ordinary.end());
	EXPECT_EQ(log, expected);
	const auto acks = read_acks(tr_peer);
	ASSERT_FALSE(acks.empty());
	EXPECT_TRUE(acks[0].nack);
	EXPECT_EQ(acks[0].seq, static_cast<std::uint16_t>(200u));
}

TEST_F(NodePriority, RealtimeEvictsBestEffortWhenCompletelyFull) {
	REQUIRE_CONFIG(config::kRxEvictOnFull);
	publish_range(1, kOrdinary, kNormal);
	publish_range(100, kReserved + 1u, kRt);

	drain();

	std::vector<int> expected = range(100, kReserved + 1u);
	const auto survivors = range(1, kOrdinary - 1u);
	expected.insert(expected.end(), survivors.begin(), survivors.end());
	EXPECT_EQ(log, expected);
}

TEST_F(NodePriority, PeerRestartDropsItsOldQueuedMessages) {
	publish({ 1u, kNormal, true, 1u }, 1);
	publish({ 2u, kNormal, false, 1u }, 2);
	publish({ 3u, kNormal, false, 1u, true }, 3); // Another sender: unaffected.
	publish({ 1u, kNormal, false, 2u }, 4);

	drain();

	EXPECT_EQ(log, (std::vector<int>{ 3, 4 }));
	EXPECT_EQ(restarts, 1);
	EXPECT_TRUE(read_acks(tr_peer).empty()); // The dropped reliable one is not ACKed.
}

TEST_F(NodePriority, DepartureDeliversTheLeaversMessagesFirst) {
	publish({ 1u, kRt, false, 1u, true }, 9);
	publish({ 1u, kLow }, 1);
	publish({ 2u, kHigh }, 2);
	const std::array<std::uint8_t, 4u> hw{ 1u, 2u, 3u, 4u };
	wire::AdvertisementSection bye{};
	bye.ver = config::kProtocolVersionMajor;
	bye.ttl_in_seconds = true;
	bye.ttl = 0u;
	bye.payload = Bytes(hw.data(), hw.size());
	send({ 3u, kNormal }, bye);

	drain();

	// Arrival order for the leaver, ahead of an earlier REALTIME message from someone else.
	ASSERT_EQ(log.size(), 4u);
	EXPECT_EQ(log[0], 1);
	EXPECT_EQ(log[1], 2);
	EXPECT_NE(std::find(log.begin() + 2, log.end(), kLeft), log.end());
	EXPECT_EQ(rx.state().peers.find(peer_id), nullptr);
}

TEST_F(NodePriority, PeerTimeoutDropsItsQueuedMessages) {
	add_peer(peer_id, peer_addr, 100u);
	on_delivery = [&](int tag) {
		if (tag == 9) {
			clk.advance_ms(200u);
			rx.tick();
		}
	};
	publish({ 1u, kNormal }, 1);
	publish({ 2u, kNormal }, 2);
	publish({ 1u, kRt, false, 1u, true }, 9);

	drain();

	EXPECT_EQ(log, (std::vector<int>{ 9 }));
	EXPECT_EQ(rx.state().peers.find(peer_id), nullptr);
}

TEST_F(NodePriority, LeaveDropsTheBacklogAndItDoesNotReturnAfterInit) {
	on_delivery = [&](int tag) {
		if (tag == 9) {
			EXPECT_EQ(rx.leave(), Status::Ok);
		}
	};
	publish({ 1u, kNormal }, 1);
	publish({ 2u, kRt }, 9);
	drain();
	EXPECT_EQ(log, (std::vector<int>{ 9 }));

	on_delivery = nullptr;
	start();
	drain();

	EXPECT_EQ(log, (std::vector<int>{ 9 }));
}

TEST_F(NodePriority, BudgetLimitsOrdinaryButNotRealtime) {
	REQUIRE_CONFIG(config::kRxDispatchBudget > 0u);
	REQUIRE_CONFIG(config::kRxDispatchBudget + 3u <= kOrdinary);
	publish_range(1, config::kRxDispatchBudget + 1u, kNormal);
	publish({ 100u, kRt }, 100);
	publish({ 101u, kRt }, 101);

	ASSERT_EQ(rx.poll(), Status::Ok);
	EXPECT_EQ(log.size(), config::kRxDispatchBudget + 2u);

	ASSERT_EQ(rx.poll(), Status::Ok);
	EXPECT_EQ(log.size(), config::kRxDispatchBudget + 3u);
}

TEST_F(NodePriority, BurstLimitLetsALowerMessageThrough) {
	REQUIRE_CONFIG(config::kSchedBurstLimit > 0u);
	REQUIRE_CONFIG(config::kPriorityLevels >= 4u);
	REQUIRE_CONFIG(config::kSchedBurstLimit + 2u <= kOrdinary);
	publish({ 1u, kLow }, 100);
	publish_range(2, config::kSchedBurstLimit + 1u, kHigh);

	drain();

	ASSERT_EQ(log.size(), config::kSchedBurstLimit + 2u);
	EXPECT_EQ(log[config::kSchedBurstLimit], 100);
}

#if LICOM_ENABLE_TIMING
TEST_F(NodePriority, DeliveryDeadlineCountsTheWaitInTheQueue) {
	start(true);
	wire::TimingSection stamp{};
	stamp.ttype = TimingType::timestamp();
	stamp.time_in_seconds = false;
	stamp.time = rx.now_us();
	wire::TimingSection deadline{};
	deadline.ttype = TimingType::delivery_deadline();
	deadline.time_in_seconds = false;
	deadline.time = 10000u;
	on_delivery = [&](int tag) {
		if (tag == 9) {
			clk.advance_ms(50u);
		}
	};
	const std::uint8_t late = 1u;
	send({ 1u, kNormal, true }, stamp, deadline, pub_section(late));
	publish({ 1u, kRt, false, 1u, true }, 9);
	drain();

	EXPECT_EQ(log, (std::vector<int>{ 9 }));
	auto acks = read_acks(tr_peer);
	ASSERT_EQ(acks.size(), 1u);
	EXPECT_TRUE(acks[0].nack);
	EXPECT_EQ(acks[0].reason, NackReason::timing());

	send({ 1u, kNormal, true }, stamp, deadline, pub_section(late)); // Retransmission.
	drain();

	acks = read_acks(tr_peer);
	ASSERT_EQ(acks.size(), 1u);
	EXPECT_TRUE(acks[0].nack);
}

TEST_F(NodePriority, UpdateDeadlineRunsFromReceptionNotDispatch) {
	rx.set_deadline_miss_handler([](TopicId, NodeId, void* ctx) { ++*static_cast<int*>(ctx); },
	                             &misses);
	wire::TimingSection update{};
	update.ttype = TimingType::update_deadline();
	update.time_in_seconds = false;
	update.time = 100000u; // 100 ms
	on_delivery = [&](int tag) {
		if (tag == 9) {
			clk.advance_ms(80u);
		}
	};
	const std::uint8_t sample = 1u;
	send({ 1u, kNormal }, update, pub_section(sample));
	publish({ 1u, kRt, false, 1u, true }, 9);
	drain();
	EXPECT_EQ(misses, 0);

	clk.advance_ms(30u); // 110 ms after reception, 30 ms after dispatch.
	rx.tick();

	EXPECT_EQ(misses, 1);
}
#endif

TEST_F(NodePriority, RetransmissionsGoOutInPriorityOrder) {
	REQUIRE_CONFIG(config::kMaxInflight >= 3u);
	REQUIRE_CONFIG(config::kMaxRequests >= 3u);
	const auto sent_priorities = [&]() {
		std::vector<int> out;
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> buf{};
		std::size_t len = 0u;
		state::LinkAddress src{};
		while (tr_peer.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src) ==
		       Status::Ok) {
			wire::MessageView view{};
			EXPECT_EQ(wire::MessageView::parse_with_suite_tag(Bytes(buf.data(), len), view),
			          Status::Ok);
			out.push_back(view.header.priority.raw());
		}
		return out;
	};

	const std::vector<int> send_order{ 3, 7, 5 };
	for (const int prio : send_order) {
		RequestOptions opts{};
		opts.prio = Priority(static_cast<std::uint8_t>(prio));
		ASSERT_EQ(
			rx.request(peer_id, EndpointId(1u), Bytes{}, nullptr, nullptr, opts),
			Status::Ok);
	}
	EXPECT_EQ(sent_priorities(), send_order); // First transmissions are immediate.

	std::vector<int> expected = send_order;
	std::stable_sort(expected.begin(), expected.end(), [](int a, int b) {
		return Priority(static_cast<std::uint8_t>(a)).local_index() >
		       Priority(static_cast<std::uint8_t>(b)).local_index();
	});

	clk.advance_ms(state::InflightTable::kInitialRtoMs);
	rx.tick();

	EXPECT_EQ(sent_priorities(), expected);
}
