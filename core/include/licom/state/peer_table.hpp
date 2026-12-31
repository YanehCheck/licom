#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "licom/config.hpp"
#include "licom/state/replay_window.hpp"
#include "licom/types/base.hpp"
#include "licom/types/capabilities.hpp"
#include "licom/types/security.hpp"

namespace licom::state {

	/** @brief Opaque, transport-independent link address (max 16 B, e.g., IPv4/IPv6 + port). */
	struct LinkAddress {
		inline static constexpr std::size_t kMaxBytes = 16u;

		std::array<std::uint8_t, kMaxBytes> bytes{};
		std::uint8_t length = 0u;

		friend constexpr bool operator==(const LinkAddress& a, const LinkAddress& b) {
			if (a.length != b.length) {
				return false;
			}
			for (std::size_t i = 0; i < a.length; ++i) {
				if (a.bytes[i] != b.bytes[i]) {
					return false;
				}
			}
			return true;
		}
		friend constexpr bool operator!=(const LinkAddress& a, const LinkAddress& b) {
			return !(a == b);
		}
	};

	/** @brief Classification of an incoming epoch relative to a peer's stored epoch. */
	enum class EpochAction : std::uint8_t {
		SameRun,   // delta == 0
		Restarted, // 1 <= delta <= 127 (or != 0 when peer has no NVM, v == 1)
		StaleDrop, // 128 <= delta <= 255
	};

	/** @brief Single entry in the per-link peer table. */
	struct PeerEntry {
		bool occupied = false;
		bool permanent = false; // true when ttl == 0xFFFF

		types::NodeId id{};
		types::HardwareId hw_id{};
		LinkAddress addr{};
		types::RestartEpoch epoch{};
		types::Capabilities caps{};

		std::uint32_t expires_at_ms = 0u;

		/** @brief Duplicate suppression window for incoming messages. */
		ReplayWindow<types::SequenceNumber> dup_window{};

#if LICOM_ENABLE_SECURITY
		/** @brief Anti-replay window for protected messages. */
		ReplayWindow<types::CryptoSequence> replay_window{};
#endif

		/** @brief Resets volatile per-run state after a peer restart (new epoch). */
		constexpr void reset_run_state(types::RestartEpoch new_epoch) {
			epoch = new_epoch;
			dup_window.reset();
#if LICOM_ENABLE_SECURITY
			replay_window.reset();
#endif
		}
	};

	/**
	 * @brief Fixed-capacity, allocation-free peer table scoped to a single link.
	 */
	class PeerTable {
	public:
		inline static constexpr std::size_t kCapacity = LICOM_MAX_PEERS;

		constexpr PeerTable() = default;

		/** @brief Returns a pointer to the entry for @p id, or nullptr if absent. */
		[[nodiscard]] PeerEntry* find(types::NodeId id) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.id == id) {
					return &entry;
				}
			}
			return nullptr;
		}

		[[nodiscard]] const PeerEntry* find(types::NodeId id) const {
			for (const auto& entry : entries_) {
				if (entry.occupied && entry.id == id) {
					return &entry;
				}
			}
			return nullptr;
		}

		/**
		 * @brief Evaluates @p incoming_epoch against @p entry.
		 *        Does NOT mutate @p entry; caller verifies auth tags first if required.
		 */
		[[nodiscard]] static constexpr EpochAction classify_epoch(const PeerEntry& entry,
		                                                          types::RestartEpoch incoming) {
			const auto delta = static_cast<std::uint8_t>(incoming.raw() - entry.epoch.raw());
			if (delta == 0u) {
				return EpochAction::SameRun;
			}
			// Nodes without NVM (v == 1) use a random epoch: treat any change as a restart.
			if (entry.caps.volatile_only) {
				return EpochAction::Restarted;
			}
			return delta <= 127u ? EpochAction::Restarted : EpochAction::StaleDrop;
		}

		/**
		 * @brief Inserts a new peer or updates an existing one from an ADVERTISEMENT.
		 * @param ttl_ms Finite TTL in milliseconds, or 0xFFFFFFFF for permanent (ttl == 0xFFFF on
		 *        wire).
		 * @return Pointer to the entry, or nullptr if the table is full.
		 */
		PeerEntry* upsert(types::NodeId id, const LinkAddress& addr, types::RestartEpoch epoch,
		                  const types::Capabilities& caps, std::uint32_t ttl_ms,
		                  std::uint32_t now_ms, bool permanent = false,
		                  const types::HardwareId& hw_id = {}) {
			PeerEntry* slot = find(id);
			const bool is_new = (slot == nullptr);

			if (is_new) {
				slot = allocate_slot();
				if (slot == nullptr) {
					return nullptr;
				}
				*slot = PeerEntry{};
				slot->occupied = true;
				slot->id = id;
				slot->epoch = epoch;
			}

			if (!hw_id.empty()) {
				slot->hw_id = hw_id;
			}
			slot->addr = addr;
			slot->caps = caps;
			slot->permanent = permanent;
			slot->expires_at_ms = permanent ? 0u : static_cast<std::uint32_t>(now_ms + ttl_ms);
			return slot;
		}

		/** @brief Removes a peer entry (e.g., on graceful departure with ttl == 0). */
		bool remove(types::NodeId id) {
			PeerEntry* slot = find(id);
			if (slot == nullptr) {
				return false;
			}
			*slot = PeerEntry{};
			return true;
		}

		/**
		 * @brief Expires all non-permanent entries whose TTL has elapsed at @p now_ms.
		 * @return Number of expired entries removed.
		 */
		template <typename Fn> std::size_t expire(std::uint32_t now_ms, Fn&& on_expired) {
			std::size_t removed = 0u;
			for (auto& entry : entries_) {
				if (!entry.occupied || entry.permanent) {
					continue;
				}
				const auto diff = static_cast<std::int32_t>(
					static_cast<std::uint32_t>(now_ms - entry.expires_at_ms));
				if (diff >= 0) {
					on_expired(entry);
					entry = PeerEntry{};
					++removed;
				}
			}
			return removed;
		}

		std::size_t expire(std::uint32_t now_ms) {
			return expire(now_ms, [](const PeerEntry&) {});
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
				entry = PeerEntry{};
			}
		}

		[[nodiscard]] auto begin() noexcept {
			return entries_.begin();
		}
		[[nodiscard]] auto end() noexcept {
			return entries_.end();
		}
		[[nodiscard]] auto begin() const noexcept {
			return entries_.begin();
		}
		[[nodiscard]] auto end() const noexcept {
			return entries_.end();
		}

	private:
		PeerEntry* allocate_slot() {
			for (auto& entry : entries_) {
				if (!entry.occupied) {
					return &entry;
				}
			}
			return nullptr;
		}

		std::array<PeerEntry, kCapacity> entries_{};
	};

} // namespace licom::state
