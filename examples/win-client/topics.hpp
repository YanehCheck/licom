#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#include "cli/console.hpp"
#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/types/base.hpp"

namespace licom_win_ref_client {

	using namespace licom;
	using namespace licom::types;

	enum Topic : std::uint16_t {
		Chat = 0x0001u,
	};

	// Dedicated handler for Topic::Chat
	inline void on_chat(helpers::Span<const std::uint8_t> payload, const PublishRxContext& ctx) {
		char hdr[config::kMaxMessageSize];
		std::snprintf(hdr, sizeof(hdr), "[chat <- 0x%04X] ", ctx.sender.raw());
		cli::print_async(std::string(hdr) + cli::format_payload(payload));
	}

	// General fallback handler for any topic without a dedicated TopicEntry
	inline void on_publish(helpers::Span<const std::uint8_t> payload, const PublishRxContext& ctx) {
		char hdr[config::kMaxMessageSize];
		std::snprintf(hdr, sizeof(hdr), "[unknw_pub 0x%04X <- 0x%04X] ", ctx.topic.raw(),
		              ctx.sender.raw());
		cli::print_async(std::string(hdr) + cli::format_payload(payload));
	}

} // namespace licom_win_ref_client
