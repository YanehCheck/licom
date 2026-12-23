#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "licom/helpers/span.hpp"
#include "licom/helpers/wrap_sequence.hpp"

// This file contains general Licom types used in the wire protocol, local state, and API.

namespace licom::types {
	/**
	 * @brief Link-unique node identifier type.
	 */
	class NodeId final {
	public:
		/**
		 * @brief Raw broadcast/special node value.
		 */
		inline static constexpr std::uint16_t kBroadcastRaw = 0xFFFFu;
		/**
		 * @brief Lowest value in the recommended static range.
		 */
		inline static constexpr std::uint16_t kStaticMinRaw = 0x0000u;
		/**
		 * @brief Highest value in the recommended static range.
		 */
		inline static constexpr std::uint16_t kStaticMaxRaw = 0xAFFFu;
		/**
		 * @brief Lowest value in the recommended dynamic range.
		 */
		inline static constexpr std::uint16_t kDynamicMinRaw = 0xB000u;
		/**
		 * @brief Highest value in the recommended dynamic range.
		 */
		inline static constexpr std::uint16_t kDynamicMaxRaw = 0xFFFEu;

		/**
		 * @brief Constructs node id with raw value 0.
		 */
		constexpr NodeId() = default;
		/**
		 * @brief Constructs node id from a raw 16-bit value.
		 */
		constexpr explicit NodeId(std::uint16_t raw) : value_(raw) {}

		/**
		 * @brief Returns the raw 16-bit node id value.
		 */
		constexpr std::uint16_t raw() const { return value_; }

		/**
		 * @brief Returns true for the broadcast/special node id value.
		 */
		constexpr bool is_broadcast() const { return value_ == kBroadcastRaw; }
		/**
		 * @brief Returns true when value is in the recommended static range.
		 */
		constexpr bool is_static() const { return value_ >= kStaticMinRaw && value_ <= kStaticMaxRaw; }
		/**
		 * @brief Returns true when value is in the recommended dynamic range.
		 */
		constexpr bool is_dynamic() const { return value_ >= kDynamicMinRaw && value_ <= kDynamicMaxRaw; }
		/**
		 * @brief Returns true when this id is not broadcast.
		 */
		constexpr bool is_unicast() const { return !is_broadcast(); }
		/**
		 * @brief Returns true when this id is valid for unicast sender identity.
		 */
		constexpr bool is_valid() const { return is_unicast(); }

		/**
		 * @brief Returns the broadcast node id.
		 */
		static constexpr NodeId broadcast() { return NodeId{ kBroadcastRaw }; }
		/**
		 * @brief Returns solicitation source id (same raw value as broadcast).
		 */
		static constexpr NodeId solicitation() { return NodeId{ kBroadcastRaw }; }

		friend constexpr bool operator==(NodeId a, NodeId b) { return a.value_ == b.value_; }
		friend constexpr bool operator!=(NodeId a, NodeId b) { return a.value_ != b.value_; }
		friend constexpr bool operator<(NodeId a, NodeId b) { return a.value_ < b.value_; }

	private:
		std::uint16_t value_ = 0;
	};

	/**
	 * @brief Permanent hardware identifier (up to 16 bytes, spec Section 6.1).
	 * @details Compared as unsigned byte strings lexicographically; if one is a prefix
	 *          of another, the shorter is lower.
	 */
	struct HardwareId final {
		inline static constexpr std::size_t kMaxBytes = 16u;

		std::array<std::uint8_t, kMaxBytes> bytes{};
		std::uint8_t length = 0u;

		/** @brief Constructs an empty HardwareId. */
		constexpr HardwareId() = default;

		/** @brief Copies up to @ref kMaxBytes from @p src; returns false if longer. */
		[[nodiscard]] constexpr bool assign(helpers::Span<const std::uint8_t> src) {
			if (src.size() > kMaxBytes) {
				return false;
			}
			length = static_cast<std::uint8_t>(src.size());
			for (std::size_t i = 0; i < kMaxBytes; ++i) {
				bytes[i] = (i < src.size()) ? src[i] : 0u;
			}
			return true;
		}

		[[nodiscard]] constexpr bool empty() const {
			return length == 0u;
		}

		[[nodiscard]] constexpr helpers::Span<const std::uint8_t> view() const {
			return helpers::Span<const std::uint8_t>(bytes.data(), length);
		}

		/** @brief Lexicographic unsigned byte comparison (shorter prefix is lower). */
		[[nodiscard]] static constexpr int compare(const HardwareId& a, const HardwareId& b) {
			const std::size_t min_len = a.length < b.length ? a.length : b.length;
			for (std::size_t i = 0; i < min_len; ++i) {
				if (a.bytes[i] != b.bytes[i]) {
					return a.bytes[i] < b.bytes[i] ? -1 : 1;
				}
			}
			if (a.length == b.length) {
				return 0;
			}
			return a.length < b.length ? -1 : 1;
		}

		friend constexpr bool operator==(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) == 0;
		}
		friend constexpr bool operator!=(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) != 0;
		}
		friend constexpr bool operator<(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) < 0;
		}
		friend constexpr bool operator<=(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) <= 0;
		}
		friend constexpr bool operator>(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) > 0;
		}
		friend constexpr bool operator>=(const HardwareId& a, const HardwareId& b) {
			return compare(a, b) >= 0;
		}
	};

	using SequenceNumber = helpers::WrapSequence<std::uint16_t, struct SequenceNumberTag>;
	using RestartEpoch = helpers::WrapSequence<std::uint8_t, struct RestartEpochTag>;

	// Ensure that these types are zero-cost abstractions

	static_assert(std::is_trivially_copyable_v<HardwareId>);
	static_assert(std::is_standard_layout_v<HardwareId>);

	static_assert(sizeof(NodeId) == sizeof(std::uint16_t));
	static_assert(std::is_trivially_copyable<NodeId>::value);
	static_assert(std::is_standard_layout<NodeId>::value);

	static_assert(sizeof(SequenceNumber) == sizeof(std::uint16_t));
	static_assert(std::is_trivially_copyable_v<SequenceNumber>);
	static_assert(std::is_standard_layout_v<SequenceNumber>);

	static_assert(sizeof(RestartEpoch) == sizeof(std::uint8_t));
	static_assert(std::is_trivially_copyable_v<RestartEpoch>);
	static_assert(std::is_standard_layout_v<RestartEpoch>);

}  // namespace licom::types
