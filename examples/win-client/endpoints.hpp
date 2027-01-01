#pragma once

#include <algorithm>
#include <cstdint>

#include "licom/node.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"

#if LICOM_ENABLE_RPC
#include "licom/services/rpc.hpp"
#endif

#if LICOM_ENABLE_PARAM
#include "licom/services/param.hpp"
#endif

namespace licom_win_ref_client {

	using namespace licom;
	using namespace licom::types;

	// ---- REQ/RESP (MESSAGE) ------------------------------------------------
	inline ResponseStatus msg_echo(helpers::Span<const std::uint8_t> payload,
	                               helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                               const RequestRxContext&) {
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		std::copy(payload.begin(), payload.end(), out.begin());
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	inline ResponseStatus msg_upper(helpers::Span<const std::uint8_t> payload,
	                                helpers::Span<std::uint8_t> out, std::size_t& out_len,
	                                const RequestRxContext&) {
		if (payload.size() > out.size()) {
			out_len = 0u;
			return ResponseStatus::error();
		}
		for (std::size_t i = 0u; i < payload.size(); ++i) {
			const auto c = payload[i];
			out[i] = (c >= 'a' && c <= 'z') ? static_cast<std::uint8_t>(c - ('a' - 'A')) : c;
		}
		out_len = payload.size();
		return ResponseStatus::ok();
	}

	// ---- RPC ---------------------------------------------------------------
#if LICOM_ENABLE_RPC
	inline std::int32_t rpc_add(std::int32_t a, std::int32_t b) {
		return a + b;
	}
#endif

	// ---- PARAM -------------------------------------------------------------
#if LICOM_ENABLE_PARAM
	inline std::int32_t g_demo_gain = 10;
#endif

} // namespace ref_endpoints
