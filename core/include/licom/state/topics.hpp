#pragma once

#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/rx_tx_context.hpp"

namespace licom::state {

	/**
	 * @brief Handler for an incoming PUBLISH on one topic.
	 * @param topic    Topic the data was published on.
	 * @param sender   NodeId of the publisher.
	 * @param payload  Non-owning view of the payload, valid only during the call.
	 * @param user_ctx Optional user pointer from TopicEntry::user_ctx.
	 * @param modifiers Control modifiers for the publish message.
	 */
	using TopicHandler = void (*)(helpers::Span<const std::uint8_t> payload,
	                              const PublishRxContext& ctx);

	/** @brief Which deadline of a topic was violated. */
	enum class DeadlineViolation : std::uint8_t {
		Local,     ///< No sample from anyone within TopicEntry::local_deadline_ms.
		Publisher, ///< A publisher missed the UPDATE_DEADLINE it announced.
	};

	/**
	 * @brief Called once per violation; the next sample re-arms supervision.
	 * @param sender For Local, the publisher of the last sample received.
	 */
	using DeadlineViolationHandler = void (*)(types::TopicId topic, types::NodeId sender,
	                                          DeadlineViolation violation, void* user_ctx);

	/** @brief Compile-time topic table entry; bind via Node::set_topic_handlers(). */
	struct TopicEntry {
		types::TopicId id{};
		TopicHandler handler = nullptr;
		void* user_ctx = nullptr; // Shared by both handlers.
		/** @brief Longest accepted gap between samples; 0 disables. Starts at the first sample. */
		std::uint32_t local_deadline_ms = 0u;
		DeadlineViolationHandler on_violation = nullptr;
	};

	/** @brief Builds an entry with deadline supervision; see DEFINE_TOPIC_ENDPOINT_WITH_DEADLINE.
	 */
	[[nodiscard]] constexpr TopicEntry make_deadline_topic(types::TopicId id, TopicHandler handler,
	                                                       std::uint32_t local_deadline_ms,
	                                                       DeadlineViolationHandler on_violation,
	                                                       void* user_ctx = nullptr) {
		return TopicEntry{ id, handler, user_ctx, local_deadline_ms, on_violation };
	}

} // namespace licom::state

/**
 * @brief Declares a pub/sub TopicEntry.
 * @param id_val Endpoint ID.
 * @param fn     TopicHandler function pointer.
 * @param ...    Optional user context pointer (defaults to nullptr).
 */
#define DEFINE_TOPIC_ENDPOINT(id_val, fn, ...)                                                     \
	::licom::state::TopicEntry {                                                                   \
		::licom::types::TopicId(id_val), (fn), ##__VA_ARGS__                                       \
	}

/**
 * @brief Declares a pub/sub TopicEntry with a local update deadline and a violation handler.
 * @param id_val      Endpoint ID.
 * @param fn          TopicHandler function pointer.
 * @param deadline_ms Local deadline in milliseconds; 0 supervises only publisher deadlines.
 * @param violation   DeadlineViolationHandler function pointer.
 * @param ...         Optional user context pointer (defaults to nullptr).
 */
#define DEFINE_TOPIC_ENDPOINT_WITH_DEADLINE(id_val, fn, deadline_ms, violation, ...)               \
	::licom::state::make_deadline_topic(::licom::types::TopicId(id_val), (fn), (deadline_ms),      \
	                                    (violation), ##__VA_ARGS__)

/**
 * @brief Builds a compile-time pub/sub topic table and binds it onto @p node via
 * set_topic_handlers().
 * @note  Binding does not subscribe; call Node::subscribe_topics() for that.
 * @param node Target licom::Node instance.
 * @param ...  One or more DEFINE_TOPIC_ENDPOINT(...) / DEFINE_TOPIC_ENDPOINT_WITH_DEADLINE(...)
 * items.
 */
#define LICOM_DEFINE_TOPIC_ENDPOINTS(node, ...)                                                    \
	do {                                                                                           \
		static constexpr ::licom::state::TopicEntry licom_topics_table_[] = { __VA_ARGS__ };       \
		(node).set_topic_handlers(::licom::helpers::Span<const ::licom::state::TopicEntry>(        \
			licom_topics_table_, sizeof(licom_topics_table_) / sizeof(licom_topics_table_[0])));   \
	} while (0)

/**
 * @brief Binds an empty pub/sub topic table onto @p node.
 * @param node Target licom::Node
 * instance.
 */
#define LICOM_DEFINE_TOPIC_ENDPOINTS_EMPTY(node)                                                   \
	do {                                                                                           \
		(node).set_topic_handlers(::licom::helpers::Span<const ::licom::state::TopicEntry>{});     \
	} while (0)
