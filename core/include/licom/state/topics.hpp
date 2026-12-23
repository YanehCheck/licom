#pragma once

#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/state/modifiers.hpp"

namespace licom::state {

	/**
	 * @brief Handler for an incoming PUBLISH on one topic.
	 * @param topic    Topic the data was published on.
	 * @param sender   NodeId of the publisher.
	 * @param payload  Non-owning view of the payload, valid only during the call.
	 * @param user_ctx Optional user pointer from TopicEntry::user_ctx.
	 * @param modifiers Control modifiers for the publish message.
	 */
	using TopicHandler = void (*)(types::TopicId topic, types::NodeId sender,
	                              helpers::Span<const std::uint8_t> payload, const state::SectionModifiers& modifiers, void* user_ctx);

	/** @brief Compile-time topic table entry; bind via Node::set_topic_handlers(). */
	struct TopicEntry {
		types::TopicId id{};
		TopicHandler handler = nullptr;
		void* user_ctx = nullptr;
	};

} // namespace licom::state

/**
 * @brief Declares a TopicEntry.
 * @param id_val Numeric topic ID (u16).
 * @param fn     TopicHandler function pointer.
 * @param ...    Optional user context pointer (defaults to nullptr).
 */
#define DEFINE_TOPIC_ENDPOINT(id_val, fn, ...)                                                     \
	::licom::state::TopicEntry {                                                                   \
		::licom::types::TopicId(id_val), (fn), ##__VA_ARGS__                                       \
	}

/**
 * @brief Defines a compile-time topic table and binds it on @p node.
 * @note Binding does not subscribe; call Node::subscribe_topics() for that.
 */
#define LICOM_DEFINE_TOPIC_ENDPOINTS(node, ...)                                                    \
	do {                                                                                           \
		static constexpr ::licom::state::TopicEntry licom_topics_table_[] = { __VA_ARGS__ };       \
		(node).set_topic_handlers(::licom::helpers::Span<const ::licom::state::TopicEntry>(        \
			licom_topics_table_, sizeof(licom_topics_table_) / sizeof(licom_topics_table_[0])));   \
	} while (0)

