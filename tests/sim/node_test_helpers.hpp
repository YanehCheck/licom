#pragma once

#include <cstdint>
#include <vector>

#include "licom/helpers/span.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/state/modifiers.hpp"

namespace licom::test {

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

} // namespace licom::test
