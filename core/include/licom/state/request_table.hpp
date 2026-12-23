#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/requests.hpp"
#include "licom/types/reason.hpp"
#include "licom/state/modifiers.hpp"

namespace licom::state {

	/** @brief Plain C-style callback for incoming RESPONSE sections. */
	using ResponseCallback = void (*)(types::NodeId sender, types::ApplicationService srv,
	                                  types::TransactionId tx_id, types::ResponseStatus status,
	                                  helpers::Span<const std::uint8_t> payload, const state::SectionModifiers& modifiers, void* user_ctx);

	/** @brief Callback invoked when an outgoing request times out (T_req) or is aborted. */
	using RequestFailureCallback = void (*)(types::NodeId dest, types::ApplicationService srv,
	                                        types::TransactionId tx_id,
	                                        types::NackReason nack_reason, void* user_ctx);

	struct RequestEntry {
		bool occupied = false;
		types::NodeId dest{};
		std::uint8_t tx_id = 0u;
		types::SequenceNumber seq{};
		std::uint8_t srv = 0u;
		std::uint32_t deadline_ms = 0u;
		ResponseCallback on_response = nullptr;
		RequestFailureCallback on_failure = nullptr;
		void* user_ctx = nullptr;
	};

	class RequestTable {
	public:
		inline static constexpr std::size_t kCapacity = kMaxRequests;

		constexpr RequestTable() = default;

		[[nodiscard]] bool in_use(types::NodeId dest, std::uint8_t tx_id) const {
			for (const auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.tx_id == tx_id) {
					return true;
				}
			}
			return false;
		}

		[[nodiscard]] bool allocate_tx_id(types::NodeId dest, std::uint8_t& out_tx_id) {
			for (std::size_t i = 0u; i < 256u; ++i) {
				const std::uint8_t candidate = next_tx_id_++;
				if (!in_use(dest, candidate)) {
					out_tx_id = candidate;
					return true;
				}
			}
			return false;
		}

		[[nodiscard]] Status insert(types::NodeId dest, std::uint8_t tx_id, types::SequenceNumber seq, std::uint8_t srv,
		       std::uint32_t deadline_ms, ResponseCallback on_response = nullptr,
		       RequestFailureCallback on_failure = nullptr, void* user_ctx = nullptr) {
			if (in_use(dest, tx_id)) {
				return Status::AlreadyExists;
			}
			for (auto& entry : entries_) {
				if (!entry.occupied) {
					entry.occupied = true;
					entry.dest = dest;
					entry.tx_id = tx_id;
					entry.seq = seq;
					entry.srv = srv;
					entry.deadline_ms = deadline_ms;
					entry.on_response = on_response;
					entry.on_failure = on_failure;
					entry.user_ctx = user_ctx;
					return Status::Ok;
				}
			}
			return Status::NoResources;
		}

		[[nodiscard]] RequestEntry* find(types::NodeId dest, std::uint8_t tx_id) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.tx_id == tx_id) {
					return &entry;
				}
			}
			return nullptr;
		}

		[[nodiscard]] const RequestEntry* find(types::NodeId dest, std::uint8_t tx_id) const {
			for (const auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.tx_id == tx_id) {
					return &entry;
				}
			}
			return nullptr;
		}

		[[nodiscard]] RequestEntry* find_by_seq(types::NodeId dest, types::SequenceNumber seq) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.seq == seq) {
					return &entry;
				}
			}
			return nullptr;
		}

		[[nodiscard]] const RequestEntry* find_by_seq(types::NodeId dest,
		                                              types::SequenceNumber seq) const {
			for (const auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.seq == seq) {
					return &entry;
				}
			}
			return nullptr;
		}

		bool remove(types::NodeId dest, std::uint8_t tx_id) {
			RequestEntry* slot = find(dest, tx_id);
			if (slot == nullptr) {
				return false;
			}
			*slot = RequestEntry{};
			return true;
		}

		bool remove_by_seq(types::NodeId dest, types::SequenceNumber seq) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest && entry.seq == seq) {
					entry = RequestEntry{};
					return true;
				}
			}
			return false;
		}

		void remove_peer(types::NodeId dest) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.dest == dest) {
					entry = RequestEntry{};
				}
			}
		}

		template <typename Fn> std::size_t expire(std::uint32_t now_ms, Fn&& on_expired) {
			std::size_t removed = 0u;
			for (auto& entry : entries_) {
				if (!entry.occupied) {
					continue;
				}
				const auto diff = static_cast<std::int32_t>(
					static_cast<std::uint32_t>(now_ms - entry.deadline_ms));
				if (diff >= 0) {
					on_expired(entry);
					entry = RequestEntry{};
					++removed;
				}
			}
			return removed;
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
				entry = RequestEntry{};
			}
			next_tx_id_ = 0u;
		}

		template <typename Fn> void drain(Fn&& fn) {
			for (auto& entry : entries_) {
				if (entry.occupied) {
					const RequestEntry copy = entry;
					(void) remove(copy.dest, copy.tx_id);
					fn(copy);
				}
			}
		}

	private:
		std::array<RequestEntry, kCapacity> entries_{};
		std::uint8_t next_tx_id_ = 0u;
	};

} // namespace licom::state
