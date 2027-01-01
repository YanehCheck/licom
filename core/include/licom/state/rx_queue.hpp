#pragma once

#if LICOM_RX_QUEUE_SLOTS > 0

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/state/peer_table.hpp"
#include "licom/types/base.hpp"
#if LICOM_ENABLE_KEY_PERMISSIONS
#include "licom/security/permissions.hpp"
#endif

namespace licom::state {
	/** @brief What must be remembered about a received message until it is dispatched. */
	struct RxMeta {
		types::NodeId sender{};
		types::SequenceNumber seq{};
		types::RestartEpoch epoch{};
		LinkAddress src{};
		std::uint32_t rx_time_us = 0u;
		std::uint32_t rx_ms = 0u;
#if LICOM_ENABLE_KEY_PERMISSIONS
		bool has_key_perms = false;
		security::KeyPermissions key_perms = security::perms::None;
#endif
	};

	/**
	 * @brief Fixed pool of RX slots, each tagged with a local priority level.
	 * @details Strict priority, FIFO within a level. Selection is a linear scan: no per-level
	 *          storage and no links to corrupt, at O(Slots) per operation.
	 *
	 *          A slot goes Free -> Filling (begin_receive) -> Queued (commit) -> Active (take_*)
	 *          -> Free (release). purge() and clear() only touch Queued slots, so they are safe
	 *          to call while a message is being received or dispatched.
	 *
	 * @tparam Slots    Maximum number of queued messages.
	 * @tparam Levels   Priority levels (1, 2, 4 or 8).
	 * @tparam Reserved Slots only REALTIME may occupy (only meaningful when Evict is true).
	 * @tparam Evict    false: stop receiving while full, leaving datagrams in the transport.
	 *                  true: keep receiving and drop by priority.
	 * @tparam Burst    0 = strict priority. N = after N picks that bypassed a waiting lower
	 *                  level, pick the oldest lower-level message. Never delays REALTIME.
	 */
	template <std::size_t Slots, unsigned Levels, std::size_t Reserved, bool Evict, unsigned Burst,
	          std::size_t MaxMessage = LICOM_MAX_MESSAGE>
	class RxQueue {
		static_assert(Slots >= 1u && Slots <= 255u, "RX queue slot count out of range");
		static_assert(Reserved < Slots, "at least one RX slot must be unreserved");

	public:
		/** @brief Evicting needs one extra slot to receive into while the queue is full. */
		inline static constexpr std::size_t kStorage = Slots + (Evict ? 1u : 0u);

		enum class SlotState : std::uint8_t { Free, Filling, Queued, Active };

		struct Slot {
			SlotState state = SlotState::Free;
			std::uint8_t level = 0u;
			bool reliable = false;
			std::uint32_t order = 0u; // Arrival order, compared modulo 2^32.
			std::size_t length = 0u;
			RxMeta meta{};
			std::array<std::uint8_t, MaxMessage> data{};
		};

		/** @brief Reserves a slot to receive into, or nullptr if the caller must not receive. */
		[[nodiscard]] Slot* begin_receive() {
			if (!Evict && size() >= Slots) {
				return nullptr;
			}
			for (Slot& s : slots_) {
				if (s.state == SlotState::Free) {
					s.state = SlotState::Filling;
					return &s;
				}
			}
			return nullptr;
		}

		/**
		 * @brief Queues a filled slot.
		 * @return false if there is no room. A best-effort message is then to be dropped; a
		 *         reliable one is to be NACKed with NO_RESOURCES.
		 */
		[[nodiscard]] bool commit(Slot& slot, unsigned level, bool reliable) {
			if (slot.state != SlotState::Filling || level >= Levels) {
				return false;
			}
			if (!has_room(level) && !evict_below(level)) {
				return false;
			}
			slot.level = static_cast<std::uint8_t>(level);
			slot.reliable = reliable;
			slot.order = next_order_++;
			slot.state = SlotState::Queued;
			return true;
		}

		/** @brief Returns a slot that was never committed to the pool (no-op otherwise). */
		void discard(Slot& slot) {
			if (slot.state == SlotState::Filling) {
				slot.state = SlotState::Free;
			}
		}

		/** @brief Takes the next message according to the scheduling policy. */
		[[nodiscard]] Slot* take_next() {
			Slot* top = nullptr;
			for (Slot& s : slots_) {
				if (s.state == SlotState::Queued && (top == nullptr || s.level > top->level ||
				                                     (s.level == top->level && older(s, *top)))) {
					top = &s;
				}
			}
			if (top == nullptr) {
				return nullptr;
			}
			if (Burst != 0u && !is_realtime_level(top->level)) {
				Slot* lower = nullptr;
				for (Slot& s : slots_) {
					if (s.state == SlotState::Queued && s.level < top->level &&
					    (lower == nullptr || older(s, *lower))) {
						lower = &s;
					}
				}
				if (lower == nullptr) {
					streak_ = 0u;
				}
				else if (streak_ >= Burst) {
					streak_ = 0u;
					top = lower;
				}
				else {
					++streak_;
				}
			}
			top->state = SlotState::Active;
			return top;
		}

		/** @brief Takes the oldest REALTIME message, ignoring everything else. */
		[[nodiscard]] Slot* take_realtime() {
			Slot* best = nullptr;
			for (Slot& s : slots_) {
				if (s.state == SlotState::Queued && is_realtime_level(s.level) &&
				    (best == nullptr || older(s, *best))) {
					best = &s;
				}
			}
			if (best != nullptr) {
				best->state = SlotState::Active;
			}
			return best;
		}

		/** @brief Takes the oldest message of one sender, regardless of priority. */
		[[nodiscard]] Slot* take_oldest_from(types::NodeId sender) {
			Slot* best = nullptr;
			for (Slot& s : slots_) {
				if (s.state == SlotState::Queued && s.meta.sender == sender &&
				    (best == nullptr || older(s, *best))) {
					best = &s;
				}
			}
			if (best != nullptr) {
				best->state = SlotState::Active;
			}
			return best;
		}

		/** @brief Frees a slot obtained from take_*(). */
		void release(Slot& slot) {
			if (slot.state == SlotState::Active) {
				slot.state = SlotState::Free;
			}
		}

		/** @brief True if this message is already waiting (a retransmission or duplicate). */
		[[nodiscard]] bool contains(types::NodeId sender, types::SequenceNumber seq,
		                            types::RestartEpoch epoch) const {
			for (const Slot& s : slots_) {
				if (s.state == SlotState::Queued && s.meta.sender == sender && s.meta.seq == seq &&
				    s.meta.epoch == epoch) {
					return true;
				}
			}
			return false;
		}

		/** @brief Drops every queued message of one sender. */
		void purge(types::NodeId sender) {
			for (Slot& s : slots_) {
				if (s.state == SlotState::Queued && s.meta.sender == sender) {
					s.state = SlotState::Free;
				}
			}
		}

		/** @brief Drops every queued message. */
		void clear() {
			for (Slot& s : slots_) {
				if (s.state == SlotState::Queued) {
					s.state = SlotState::Free;
				}
			}
			streak_ = 0u;
		}

		/** @brief Number of queued messages. */
		[[nodiscard]] std::size_t size() const {
			std::size_t n = 0u;
			for (const Slot& s : slots_) {
				n += (s.state == SlotState::Queued) ? 1u : 0u;
			}
			return n;
		}

		[[nodiscard]] static constexpr bool is_realtime_level(unsigned level) {
			return Levels > 1u && level == Levels - 1u;
		}

	private:
		[[nodiscard]] static bool older(const Slot& a, const Slot& b) {
			return static_cast<std::int32_t>(a.order - b.order) < 0;
		}

		[[nodiscard]] bool has_room(unsigned level) const {
			if (!Evict) {
				return true; // begin_receive() only hands out a slot while there is room.
			}
			std::size_t total = 0u;
			std::size_t ordinary = 0u;
			for (const Slot& s : slots_) {
				if (s.state == SlotState::Queued) {
					++total;
					ordinary += is_realtime_level(s.level) ? 0u : 1u;
				}
			}
			return total < Slots && (is_realtime_level(level) || ordinary < Slots - Reserved);
		}

		/** @brief Drops the newest best-effort message of the lowest level below @p level. */
		[[nodiscard]] bool evict_below(unsigned level) {
			Slot* victim = nullptr;
			for (Slot& s : slots_) {
				if (s.state != SlotState::Queued || s.reliable || s.level >= level) {
					continue;
				}
				if (victim == nullptr || s.level < victim->level ||
				    (s.level == victim->level && older(*victim, s))) {
					victim = &s;
				}
			}
			if (victim == nullptr) {
				return false;
			}
			victim->state = SlotState::Free;
			return true;
		}

		std::array<Slot, kStorage> slots_{};
		std::uint32_t next_order_ = 0u;
		unsigned streak_ = 0u;
	};
} // namespace licom::state

#endif // LICOM_RX_QUEUE_SLOTS > 0
