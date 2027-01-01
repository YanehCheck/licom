#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/reason.hpp"

namespace licom::state {

	/** @brief Returns true if @p reason is transient and eligible for retry. */
	[[nodiscard]] constexpr bool is_transient_nack(types::NackReason reason) {
		switch (reason.reason()) {
			case types::NackReason::Reason::NoResources:
			case types::NackReason::Reason::Busy:
			case types::NackReason::Reason::Gateway:
				return true;
			default:
				return false;
		}
	}

	/** @brief Single reliable unicast entry awaiting acknowledgment. */
	struct InflightEntry {
		bool occupied = false;
		types::NodeId dest{};
		LinkAddress dest_addr{};
		types::SequenceNumber seq{};
		types::Priority prio = types::Priority::default_value();
		std::array<std::uint8_t, LICOM_MAX_MESSAGE> frame{};
		std::size_t frame_len = 0u;
		std::uint8_t tx_count = 0u;
		std::uint32_t rto_ms = 0u;
		std::uint32_t next_retry_at_ms = 0u;
	};

	/**
	 * @brief Fixed-capacity table tracking reliable unicast messages (`A=1`) awaiting ACK.
	 * @details Uses exponential backoff (100 ms -> doubling, capped at 1000 ms) up to
	 *          5 total transmissions.
	 */
	class InflightTable {
	public:
		inline static constexpr std::size_t kCapacity = LICOM_MAX_INFLIGHT;
		inline static constexpr std::uint32_t kInitialRtoMs = 100u;
		inline static constexpr std::uint32_t kMaxRtoMs = 1000u;
		inline static constexpr std::uint8_t kMaxTransmissions = 5u;

		/** @brief Inserts an encoded reliable unicast frame into the inflight table. */
		[[nodiscard]] Status insert(types::NodeId dest, const LinkAddress& dest_addr,
		                            types::SequenceNumber seq, types::Priority prio,
		                            helpers::Span<const std::uint8_t> frame_bytes,
		                            std::uint32_t now_ms) {
			if (dest.is_broadcast() || frame_bytes.empty()) {
				return Status::BadValue;
			}
			if (frame_bytes.size() > LICOM_MAX_MESSAGE) {
				return Status::BadLength;
			}

			for (auto& entry : entries_) {
				if (!entry.occupied) {
					entry.occupied = true;
					entry.dest = dest;
					entry.dest_addr = dest_addr;
					entry.seq = seq;
					entry.prio = prio;
					std::memcpy(entry.frame.data(), frame_bytes.data(), frame_bytes.size());
					entry.frame_len = frame_bytes.size();
					entry.tx_count = 1u;
					entry.rto_ms = kInitialRtoMs;
					entry.next_retry_at_ms = static_cast<std::uint32_t>(now_ms + kInitialRtoMs);
					return Status::Ok;
				}
			}
			return Status::NoResources;
		}

		/** @brief Finds an occupied entry matching (@p dest, @p seq), or nullptr. */
		[[nodiscard]] InflightEntry* find(types::NodeId dest, types::SequenceNumber seq) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.seq == seq) {
					return &entry;
				}
			}
			return nullptr;
		}

		/** @brief Removes an entry matching (@p dest, @p seq). Returns true if found. */
		bool remove(types::NodeId dest, types::SequenceNumber seq) {
			InflightEntry* entry = find(dest, seq);
			if (entry == nullptr) {
				return false;
			}
			*entry = InflightEntry{};
			return true;
		}

		/** @brief Returns true if @p entry's retry timer is due at @p now_ms (modular 32-bit). */
		[[nodiscard]] static bool is_due(const InflightEntry& entry, std::uint32_t now_ms) {
			const auto diff = static_cast<std::int32_t>(
				static_cast<std::uint32_t>(now_ms - entry.next_retry_at_ms));
			return diff >= 0;
		}

		/** @brief Advances @p entry's transmission count and doubles RTO up to kMaxRtoMs. */
		static void schedule_next_retry(InflightEntry& entry, std::uint32_t now_ms) {
			++entry.tx_count;
			entry.rto_ms = (std::min)(entry.rto_ms * 2u, kMaxRtoMs);
			entry.next_retry_at_ms = static_cast<std::uint32_t>(now_ms + entry.rto_ms);
		}

		[[nodiscard]] InflightEntry& at(std::size_t idx) {
			return entries_[idx];
		}

		[[nodiscard]] const InflightEntry& at(std::size_t idx) const {
			return entries_[idx];
		}

		[[nodiscard]] std::size_t size() const {
			std::size_t count = 0u;
			for (const auto& entry : entries_) {
				if (entry.occupied) {
					++count;
				}
			}
			return count;
		}

		void clear() {
			for (auto& entry : entries_) {
				entry = InflightEntry{};
			}
		}

	private:
		std::array<InflightEntry, kCapacity> entries_{};
	};

} // namespace licom::state

