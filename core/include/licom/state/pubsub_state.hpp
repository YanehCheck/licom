#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/pubsub.hpp"

namespace licom::state {

	/** @brief Fixed-capacity set of topics this node is locally subscribed to. */
	class SubscriptionSet {
	public:
		inline static constexpr std::size_t kCapacity = config::kMaxSubscriptions;

		constexpr SubscriptionSet() = default;

		[[nodiscard]] bool contains(types::TopicId topic) const {
			for (const auto& entry : entries_) {
				if (entry.occupied && entry.topic == topic) {
					return true;
				}
			}
			return false;
		}

		[[nodiscard]] Status insert(types::TopicId topic) {
			if (contains(topic)) {
				return Status::Ok;
			}
			for (auto& entry : entries_) {
				if (!entry.occupied) {
					entry.occupied = true;
					entry.topic = topic;
					return Status::Ok;
				}
			}
			return Status::NoResources;
		}

		bool remove(types::TopicId topic) {
			for (auto& entry : entries_) {
				if (entry.occupied && entry.topic == topic) {
					entry = Entry{};
					return true;
				}
			}
			return false;
		}

		template <typename Fn> void for_each(Fn&& fn) const {
			for (const auto& entry : entries_) {
				if (entry.occupied) {
					fn(entry.topic);
				}
			}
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
				entry = Entry{};
			}
		}

	private:
		struct Entry {
			bool occupied = false;
			types::TopicId topic{};
		};

		std::array<Entry, kCapacity> entries_{};
	};

#if LICOM_ENABLE_SUBSCRIBER_TRACKING

	/** @brief Fixed-capacity publisher table: registered topics -> subscribed peer NodeIds. */
	class SubscriberTable {
	public:
		inline static constexpr std::size_t kMaxTopics = config::kMaxPubTopics;
		inline static constexpr std::size_t kMaxSubscribers = config::kMaxSubscribers;

		struct TopicSlot {
			bool occupied = false;
			types::TopicId topic{};
			std::array<types::NodeId, kMaxSubscribers> subscribers{};
			std::array<bool, kMaxSubscribers> sub_used{};
		};

		constexpr SubscriberTable() = default;

		[[nodiscard]] Status register_topic(types::TopicId topic) {
			if (find_topic(topic) != nullptr) {
				return Status::Ok;
			}
			for (auto& slot : topics_) {
				if (!slot.occupied) {
					slot = TopicSlot{};
					slot.occupied = true;
					slot.topic = topic;
					return Status::Ok;
				}
			}
			return Status::NoResources;
		}

		bool unregister_topic(types::TopicId topic) {
			TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return false;
			}
			*slot = TopicSlot{};
			return true;
		}

		[[nodiscard]] bool is_registered(types::TopicId topic) const {
			return find_topic(topic) != nullptr;
		}

		[[nodiscard]] Status add_subscriber(types::TopicId topic, types::NodeId peer) {
			TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return Status::NotFound;
			}
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (slot->sub_used[i] && slot->subscribers[i] == peer) {
					return Status::Ok;
				}
			}
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (!slot->sub_used[i]) {
					slot->sub_used[i] = true;
					slot->subscribers[i] = peer;
					return Status::Ok;
				}
			}
			return Status::NoResources;
		}

		bool remove_subscriber(types::TopicId topic, types::NodeId peer) {
			TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return false;
			}
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (slot->sub_used[i] && slot->subscribers[i] == peer) {
					slot->sub_used[i] = false;
					slot->subscribers[i] = types::NodeId{};
					return true;
				}
			}
			return false;
		}

		void remove_peer(types::NodeId peer) {
			for (auto& slot : topics_) {
				if (!slot.occupied) {
					continue;
				}
				for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
					if (slot.sub_used[i] && slot.subscribers[i] == peer) {
						slot.sub_used[i] = false;
						slot.subscribers[i] = types::NodeId{};
					}
				}
			}
		}

		template <typename Fn> void for_each_subscriber(types::TopicId topic, Fn&& fn) const {
			const TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return;
			}
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (slot->sub_used[i]) {
					fn(slot->subscribers[i]);
				}
			}
		}

		void clear() {
			for (auto& slot : topics_) {
				slot = TopicSlot{};
			}
		}

		[[nodiscard]] std::size_t subscriber_count(types::TopicId topic) const {
			const TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return 0u;
			}
			std::size_t count = 0u;
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (slot->sub_used[i]) {
					++count;
				}
			}
			return count;
		}

		[[nodiscard]] types::NodeId first_subscriber(types::TopicId topic) const {
			const TopicSlot* slot = find_topic(topic);
			if (slot == nullptr) {
				return types::NodeId::broadcast();
			}
			for (std::size_t i = 0u; i < kMaxSubscribers; ++i) {
				if (slot->sub_used[i]) {
					return slot->subscribers[i];
				}
			}
			return types::NodeId::broadcast();
		}

	private:
		[[nodiscard]] TopicSlot* find_topic(types::TopicId topic) {
			for (auto& slot : topics_) {
				if (slot.occupied && slot.topic == topic) {
					return &slot;
				}
			}
			return nullptr;
		}

		[[nodiscard]] const TopicSlot* find_topic(types::TopicId topic) const {
			for (const auto& slot : topics_) {
				if (slot.occupied && slot.topic == topic) {
					return &slot;
				}
			}
			return nullptr;
		}

		std::array<TopicSlot, kMaxTopics> topics_{};
	};

#endif // LICOM_ENABLE_SUBSCRIBER_TRACKING

} // namespace licom::state
