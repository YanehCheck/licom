#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/types/requests.hpp"
#include "licom/state/modifiers.hpp"

namespace licom::state {

	/**
	 * @brief Client handler for an incoming REQUEST endpoint.
	 * @param sender      NodeId of the requesting client.
	 * @param endpoint_id Target endpoint identifier.
	 * @param payload     Non-owning view of the incoming request payload bytes.
	 * @param out_buf     Scratch buffer for writing the response payload.
	 * @param out_len     Set to the number of bytes written to @p out_buf.
	 * @param modifiers Modifiers attached to the REQUEST section.
	 * @param user_ctx    Optional user pointer from EndpointEntry::user_ctx.
	 * @return Application-level ResponseStatus sent back in the RESPONSE section.
	 */
	using RequestHandler = types::ResponseStatus (*)(types::NodeId sender,
	                                  helpers::Span<const std::uint8_t> payload,
	                                  helpers::Span<std::uint8_t> out_buf, std::size_t& out_len,
	                                                 const SectionModifiers& modifiers,
	                                                 void* user_ctx);
	/**
	 * @brief Compile-time endpoint table entry
	 * @details Scoped to a single ApplicationService; bind via Node::set_service_endpoints().
	 */
	struct EndpointEntry {
		types::EndpointId id{};
		RequestHandler handler = nullptr;
		void* user_ctx = nullptr;
		bool ack_before_dispatch = false;
	};

} // namespace licom::state
/**
 * @brief Declares an EndpointEntry with default piggybacked ACK/Response.
 * @param id_val Numeric endpoint ID (u16).
 * @param fn     RequestHandler function pointer.
 * @param ...    Optional user context pointer (defaults to nullptr).
 */
#define DEFINE_ENDPOINT(id_val, fn, ...)                                                           \
	::licom::state::EndpointEntry {                                                                \
		::licom::types::EndpointId(id_val), (fn), ##__VA_ARGS__                                    \
	}

#define LICOM_EP_EXPAND(x) x

#define LICOM_EP_SLOW_2(id_val, fn)                                                                \
	::licom::state::EndpointEntry {                                                                \
		::licom::types::EndpointId(id_val), (fn), nullptr, true                                    \
	}

#define LICOM_EP_SLOW_3(id_val, fn, ctx)                                                           \
	::licom::state::EndpointEntry {                                                                \
		::licom::types::EndpointId(id_val), (fn), (ctx), true                                      \
	}

#define LICOM_EP_SLOW_PICK(_1, _2, _3, NAME, ...) NAME

/**
 * @brief Declares an EndpointEntry that sends a standalone ACK before dispatching @p fn.
 *        Useful for slower handlers or when ACK latency is critical.
 * @param id_val Numeric endpoint ID (u16).
 * @param fn     RequestHandler function pointer.
 * @param ...    Optional user context pointer (defaults to nullptr).
 */
#define DEFINE_ENDPOINT_SLOW(...)                                                                  \
	LICOM_EP_EXPAND(LICOM_EP_SLOW_PICK(__VA_ARGS__, LICOM_EP_SLOW_3, LICOM_EP_SLOW_2)(__VA_ARGS__))
/**
 * @brief Defines a compile-time endpoint table and binds it via @p setter on @p node.
 * @param node   Target licom::Node instance.
 * @param setter Service setter name (e.g. set_message_endpoints, set_rpc_endpoints).
 * @param ...    One or more DEFINE_ENDPOINT(...) / DEFINE_ENDPOINT_SLOW(...) items.
 */
#define LICOM_DEFINE_ENDPOINTS(node, setter, ...)                                                  \
	do {                                                                                           \
		static constexpr ::licom::state::EndpointEntry licom_endpoints_table_[] = { __VA_ARGS__ }; \
		(node).setter(::licom::helpers::Span<const ::licom::state::EndpointEntry>(                 \
			licom_endpoints_table_,                                                                \
			sizeof(licom_endpoints_table_) / sizeof(licom_endpoints_table_[0])));                  \
	} while (0)

/**
 * @brief Shorthand for defining and binding the default MESSAGE (srv=0) endpoint table.
 * @param node Target licom::Node instance.
 * @param ...  One or more DEFINE_ENDPOINT(...) / DEFINE_ENDPOINT_SLOW(...) items.
 */
#define LICOM_DEFINE_MESSAGE_ENDPOINTS(node, ...)                                                  \
	LICOM_DEFINE_ENDPOINTS((node), set_message_endpoints, __VA_ARGS__)
