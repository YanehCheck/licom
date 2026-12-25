#pragma once

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include "licom/helpers/span.hpp"
#include "licom/node.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/message.hpp"
#include "licom/wire/sections.hpp"
#include "sim/sim_network.hpp"

// Passing the constant through a function avoids MSVC C4127 on compile-time conditions.
#define REQUIRE_CONFIG(cond)                                                                       \
	do {                                                                                           \
		if (!licom::test::is_true(cond)) {                                                         \
			GTEST_SKIP() << "needs: " << #cond;                                                    \
		}                                                                                          \
	} while (false)

namespace licom::test {

	inline bool is_true(bool value) {
		return value;
	}

	template <std::size_t N>
	helpers::Span<const std::uint8_t> as_bytes(const std::array<std::uint8_t, N>& a) {
		return helpers::Span<const std::uint8_t>(a.data(), a.size());
	}

	inline NodeConfig make_quiet_cfg(types::NodeId id) {
		NodeConfig cfg{};
		cfg.node_id = id;
		cfg.startup_adv_count = 0u;
		cfg.solicit_on_startup = false;
		return cfg;
	}

	inline void drain(licom::Node& node, std::size_t polls = 64u) {
		for (std::size_t i = 0u; i < polls; ++i) {
			ASSERT_EQ(node.poll(), Status::Ok);
		}
	}

	struct ReceivedPub {
		types::TopicId topic{};
		types::NodeId sender{};
		std::vector<std::uint8_t> payload{};
		state::SectionModifiers modifiers{};
	};

	struct PubCapture {
		std::vector<ReceivedPub> items{};

		static void on_publish(types::TopicId topic, types::NodeId sender,
		                       helpers::Span<const std::uint8_t> payload,
		                       const state::SectionModifiers& modifiers, void* ctx) {
			auto* self = static_cast<PubCapture*>(ctx);
			ReceivedPub rec{};
			rec.topic = topic;
			rec.sender = sender;
			rec.modifiers = modifiers;
			rec.payload.assign(payload.data(), payload.data() + payload.size());
			self->items.push_back(std::move(rec));
		}
	};

	struct AckSeen {
		bool nack;
		std::uint16_t seq;
		types::NackReason reason;
	};

	// Sections of the next datagram queued for tr. Spans point into rx_buf.
	inline std::vector<wire::ParsedSection> next_frame(
		sim::SimTransport& tr, std::array<std::uint8_t, LICOM_MAX_MESSAGE>& rx_buf,
		std::size_t& rx_len) {
		std::vector<wire::ParsedSection> sections;
		state::LinkAddress src{};
		wire::MessageView view{};
		if (tr.receive(helpers::Span<std::uint8_t>(rx_buf.data(), rx_buf.size()), rx_len, src) !=
		        Status::Ok ||
		    wire::MessageView::parse_with_suite_tag(
				helpers::Span<const std::uint8_t>(rx_buf.data(), rx_len), view) != Status::Ok) {
			ADD_FAILURE() << "no valid frame to read";
			return sections;
		}
		wire::SectionIterator it(view.sections);
		while (!it.done()) {
			wire::ParsedSection sec{};
			if (it.next(sec) != Status::Ok) {
				ADD_FAILURE() << "bad section";
				break;
			}
			sections.push_back(sec);
		}
		return sections;
	}

	// Consumes everything queued for tr and returns the ACK/NACK sections.
	inline std::vector<AckSeen> read_acks(sim::SimTransport& tr) {
		std::vector<AckSeen> acks;
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> buf{};
		std::size_t len = 0u;
		state::LinkAddress src{};
		while (tr.receive(helpers::Span<std::uint8_t>(buf.data(), buf.size()), len, src) ==
		       Status::Ok) {
			wire::MessageView view{};
			if (wire::MessageView::parse_with_suite_tag(
					helpers::Span<const std::uint8_t>(buf.data(), len), view) != Status::Ok) {
				ADD_FAILURE() << "unparsable frame";
				continue;
			}
			wire::SectionIterator it(view.sections);
			wire::ParsedSection sec{};
			while (!it.done() && it.next(sec) == Status::Ok) {
				if (sec.type == wire::SectionType::Ack) {
					acks.push_back(
						{ sec.data.ack.nack, sec.data.ack.seq.raw(), sec.data.ack.reason });
				}
			}
		}
		return acks;
	}

} // namespace licom::test
