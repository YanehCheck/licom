#pragma once

#include <cstdint>
#include <type_traits>

#include "licom/helpers/wrap_sequence.hpp"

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
		static constexpr ResponseStatus error() {
			return ResponseStatus(1u);
		}
		static constexpr ResponseStatus bad_args() {
			return ResponseStatus(2u);
		}	
		static constexpr ResponseStatus timing_violation() {
			return ResponseStatus(3u);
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
	
	using TransactionId = helpers::WrapSequence<std::uint8_t, struct TransactionIdTag>;

/**
	 * @brief Application service identifier.
	 */
	struct ApplicationService final {
		enum class Service : std::uint8_t {
			Message = 0x0u,
			Rpc = 0x1u,
			Parameters = 0x2u,
			Diagnostics = 0x3u,
			Leases = 0x4u,
			Ota = 0x5u,
		};

		constexpr ApplicationService() = default;

		constexpr explicit ApplicationService(std::uint8_t raw_id)
			: service_(static_cast<Service>(raw_id)) {}

		constexpr explicit ApplicationService(Service s) : service_(s) {}

		static constexpr ApplicationService from_raw(std::uint8_t raw_id) {
			return ApplicationService(raw_id);
		}

		static constexpr ApplicationService from_service(Service s) {
			return ApplicationService(s);
		}

		static constexpr ApplicationService message() {
			return from_service(Service::Message);
		}
		static constexpr ApplicationService rpc() {
			return from_service(Service::Rpc);
		}
		static constexpr ApplicationService parameters() {
			return from_service(Service::Parameters);
		}
		static constexpr ApplicationService diagnostics() {
			return from_service(Service::Diagnostics);
		}
		static constexpr ApplicationService leases() {
			return from_service(Service::Leases);
		}
		static constexpr ApplicationService ota() {
			return from_service(Service::Ota);
		}

		constexpr std::uint8_t raw() const {
			return static_cast<std::uint8_t>(service_);
		}

		constexpr Service service() const {
			return service_;
		}

		constexpr bool is_known() const {
			switch (service_) {
				case Service::Message:
				case Service::Rpc:
				case Service::Parameters:
				case Service::Diagnostics:
				case Service::Leases:
				case Service::Ota:
					return true;
				default:
					return false;
			}
		}

		friend constexpr bool operator==(ApplicationService lhs, ApplicationService rhs) {
			return lhs.service_ == rhs.service_;
		}
		friend constexpr bool operator!=(ApplicationService lhs, ApplicationService rhs) {
			return lhs.service_ != rhs.service_;
		}
		friend constexpr bool operator==(ApplicationService lhs, Service rhs) {
			return lhs.service_ == rhs;
		}
		friend constexpr bool operator==(Service lhs, ApplicationService rhs) {
			return lhs == rhs.service_;
		}
		friend constexpr bool operator!=(ApplicationService lhs, Service rhs) {
			return lhs.service_ != rhs;
		}
		friend constexpr bool operator!=(Service lhs, ApplicationService rhs) {
			return lhs != rhs.service_;
		}

	private:
		Service service_ = Service::Message;
	};


	static_assert(sizeof(ApplicationService) == sizeof(std::uint8_t));
	static_assert(std::is_trivially_copyable_v<ApplicationService>);
	static_assert(std::is_standard_layout_v<ApplicationService>);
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
