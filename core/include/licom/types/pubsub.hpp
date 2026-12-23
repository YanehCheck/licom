#pragma once

#include <cstdint>
#include <type_traits>

#include "licom/helpers/span.hpp"

// This file contains pub/sub related Licom types used in the wire protocol, local state, and API.

namespace licom::types {
	/**
	 * @brief Publish/Subscribe topic identifier type.
	 */
	class TopicId final {
	public:
		constexpr TopicId() = default;
		constexpr explicit TopicId(std::uint16_t raw) : value_(raw) {}
		/**
		 * @brief Returns the raw 16-bit topic id value.
		 */
		constexpr std::uint16_t raw() const {
			return value_;
		}
		friend constexpr bool operator==(TopicId a, TopicId b) {
			return a.value_ == b.value_;
		}
		friend constexpr bool operator!=(TopicId a, TopicId b) {
			return a.value_ != b.value_;
		}

	private:
		std::uint16_t value_ = 0;
	};

	struct PublishItem {
		TopicId topic;
		helpers::Span<const std::uint8_t> payload;
	};

	static_assert(sizeof(TopicId) == sizeof(std::uint16_t));
	static_assert(std::is_trivially_copyable<TopicId>::value);
	static_assert(std::is_standard_layout<TopicId>::value);
} // namespace licom::types
