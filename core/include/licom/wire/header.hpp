#pragma once

#include <cstddef>
#include <type_traits>

#include "licom/status.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/base.hpp"
#include "licom/wire/writer.hpp"
#include "licom/wire/reader.hpp"

namespace licom::wire {
	/**
	 * @brief Common 8-byte wire header present at the start of every message (Section 3.2).
	 * @details Layout:
	 * - bytes 0-1: destination (u16, 0xFFFF = broadcast/all nodes)
	 * - bytes 2-3: sender (u16, 0xFFFF = no node ID yet)
	 * - bytes 4-5: sequence (u16)
	 * - byte 6: epoch (u8)
	 * - byte 7: flags (bits 7-4 reserved = 0, bit 3 = ack requested, bits 2-0 = priority)
	 */
	struct CommonHeader {
		inline static constexpr std::size_t kSize = 8;

		/** @brief Destination node identifier (`0xFFFF` for broadcast). */
		types::NodeId destination = types::NodeId::broadcast();

		/** @brief Sender node identifier (`0xFFFF` when unassigned). */
		types::NodeId sender = types::NodeId::broadcast();

		/** @brief Per-sender sequence number. */
		types::SequenceNumber sequence{};

		/** @brief Sender restart epoch. */
		types::RestartEpoch epoch{};

		/** @brief True if acknowledgment is requested (flag bit 3). */
		bool ack_requested = false;

		/** @brief Message priority (flag bits 2-0). */
		types::Priority priority = types::Priority::default_value();

		/**
		 * @brief Decodes a CommonHeader from the reader.
		 * @param in Byte reader positioned at the start of the header.
		 * @param out Output header populated on success; unspecified on failure.
		 * @return Status::Ok on success, Status::Truncated if fewer than kSize bytes remain,
		 * or an error status if reserved bits are non-zero.
		 */
		[[nodiscard]] static Status decode(Reader& in, CommonHeader& out);

		/**
		 * @brief Encodes this CommonHeader (8 bytes) into the writer.
		 * @param out Byte writer with space for at least kSize bytes.
		 * @return Status::Ok on success, or an error status if writing fails.
		 */
		[[nodiscard]] Status encode(Writer& out) const;

		friend constexpr bool operator==(const CommonHeader& a, const CommonHeader& b) {
			return a.destination == b.destination && a.sender == b.sender &&
			       a.sequence == b.sequence && a.epoch == b.epoch &&
			       a.ack_requested == b.ack_requested && a.priority == b.priority;
		}

		friend constexpr bool operator!=(const CommonHeader& a, const CommonHeader& b) {
			return !(a == b);
		}
	};

	static_assert(std::is_trivially_copyable_v<CommonHeader>);
	static_assert(std::is_standard_layout_v<CommonHeader>);

} // namespace licom::wire
