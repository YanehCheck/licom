#pragma once

#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/pubsub.hpp"

namespace licom::interfaces {

	/**
	 * @brief Single-hop, unreliable datagram transport abstraction.
	 * @details Implementations preserve message boundaries and discard corrupted
	 *          frames before returning them to the core.
	 */
	class ITransport {
	public:
		virtual ~ITransport() = default;

		/** @brief Opens the link and joins the all-nodes group if applicable. */
		[[nodiscard]] virtual Status init() = 0;

		/** @brief Maximum datagram payload size this link can carry without fragmentation. */
		[[nodiscard]] virtual std::size_t max_datagram_size() const = 0;

		/** @brief Returns true if the link supports native topic multicast groups. */
		[[nodiscard]] virtual bool supports_multicast() const = 0;

		/**
		 * @brief Sends a single datagram to a unicast link address.
		 * @param dest Target link address.
		 * @param datagram Encoded message bytes.
		 * @param prio Priority hint for the underlying link (e.g., DSCP on UDP).
		 */
		[[nodiscard]] virtual Status send_unicast(const state::LinkAddress& dest,
		                                          helpers::Span<const std::uint8_t> datagram,
		                                          types::Priority prio) = 0;

		/**
		 * @brief Sends a datagram to all nodes on the link (all-nodes multicast or broadcast).
		 * @param datagram Encoded message bytes.
		 * @param prio Priority hint for the underlying link.
		 */
		[[nodiscard]] virtual Status send_broadcast(helpers::Span<const std::uint8_t> datagram,
		                                            types::Priority prio) = 0;

		/**
		 * @brief Non-blocking receive of a single datagram.
		 * @param buffer Caller-owned buffer to receive into.
		 * @param out_len Number of bytes written into @p buffer on success.
		 * @param out_src Source link address of the sender on success.
		 * @return Status::Ok if a datagram was received, Status::WouldBlock if none is
		 *         ready, or an error status on transport failure.
		 */
		[[nodiscard]] virtual Status receive(helpers::Span<std::uint8_t> buffer,
		                                     std::size_t& out_len, state::LinkAddress& out_src) = 0;

		/**
		 * @brief Sends a publication datagram to a topic's group address.
		 * @details Use only when the message targets a single topic (one PUBLISH section,
		 *          optionally preceded by its modifier sections). Batched messages with
		 *          other sections or multiple topics must use send_broadcast(). Behaviour for transports
		 *          without native topic groups falls back to broadcast.
		 */
		[[nodiscard]] virtual Status send_topic(types::TopicId topic,
		                                        helpers::Span<const std::uint8_t> datagram,
		                                        types::Priority prio) = 0;

		/**
		 * @brief Joins the multicast group for @p topic (no-op if unsupported by the link).
		 * @details Must succeed before transmitting a SUBSCRIBE message for @p topic.
		 *          On failure, do not send SUBSCRIBE and report the error.
		 */
		[[nodiscard]] virtual Status join_topic(types::TopicId topic) = 0;

		/**
		 * @brief Leaves the multicast group for @p topic (no-op if unsupported by the link).
		 * @details Call after sending the corresponding unsubscribe message.
		 */
		[[nodiscard]] virtual Status leave_topic(types::TopicId topic) = 0;

		/** @brief Returns the link-layer hardware identifier if available (empty if unsupported). */
		[[nodiscard]] virtual types::HardwareId hardware_id() const {
			return types::HardwareId{};
		}
	};

} // namespace licom::interfaces
