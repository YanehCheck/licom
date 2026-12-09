#pragma once

#include <cstdint>
#include <type_traits>

using licom::helpers::WrapSequence;

// This file contains request/response related Licom types used in the wire protocol, local state, and API.

namespace licom::types {
	/**
	 * @brief Service endpoint identifier type.
	 */
	class EndpointId final {
	public:
		constexpr EndpointId() = default;
		constexpr explicit EndpointId(std::uint16_t raw) : value_(raw) {}
		/**
		 * @brief Returns the raw 16-bit endpoint id value.
		 */
		constexpr std::uint16_t raw() const {
			return value_;
		}
		friend constexpr bool operator==(EndpointId a, EndpointId b) {
			return a.value_ == b.value_;
		}
		friend constexpr bool operator!=(EndpointId a, EndpointId b) {
			return a.value_ != b.value_;
		}

	private:
		std::uint16_t value_ = 0;
	};

	struct ResponseStatus final {
		constexpr ResponseStatus() = default;
		constexpr explicit ResponseStatus(std::uint8_t raw_code) : code_(raw_code) {}

		static constexpr ResponseStatus from_raw(std::uint8_t raw_code) {
			return ResponseStatus(raw_code);
		}
		static constexpr ResponseStatus ok() {
			return ResponseStatus(0u);
		}

		constexpr bool is_ok() const {
			return code_ == 0u;
		}

		constexpr std::uint8_t raw() const {
			return code_;
		}

		friend constexpr bool operator==(ResponseStatus a, ResponseStatus b) {
			return a.code_ == b.code_;
		}
		friend constexpr bool operator!=(ResponseStatus a, ResponseStatus b) {
			return a.code_ != b.code_;
		}

	private:
		std::uint8_t code_ = 0;
	};
	
	using TransactionId = WrapSequence<std::uint8_t, struct TransactionIdTag>;

	enum class ApplicationService : std::uint8_t {
		Message      = 0x0u,
		Rpc          = 0x1u,
		Paramaters   = 0x2u,
		Diagnostics  = 0x3u,
		Leases       = 0x4u,
	};

	
	static_assert(std::is_trivially_copyable_v<ResponseStatus>);
	static_assert(std::is_standard_layout_v<ResponseStatus>);
	static_assert(sizeof(ResponseStatus) == sizeof(std::uint8_t));
	static_assert(sizeof(EndpointId) == sizeof(std::uint16_t));
	static_assert(std::is_trivially_copyable<EndpointId>::value);
	static_assert(std::is_standard_layout<EndpointId>::value);
	static_assert(sizeof(TransactionId) == sizeof(std::uint8_t));
	static_assert(std::is_trivially_copyable_v<TransactionId>);
	static_assert(std::is_standard_layout_v<TransactionId>);
} // namespace licom::types
