#pragma once

#include <cstdint>
#include <optional>
#include <type_traits>

#include "licom/status.hpp"

namespace licom::types {

	/**
	 * @brief Reason codes for negative acknowledgments.
	 * @details Zero-overhead wrapper over an 8-bit NACK reason code.
	 */
	struct NackReason final {
		enum class Reason : std::uint8_t {
			Unspecified = 0x00,
			Malformed = 0x01,
			BadSection = 0x02,
			BadValue = 0x03,
			Unsupported = 0x04,
			TooLarge = 0x05,
			Timing = 0x06,
			Security = 0x07,
			NoResources = 0x08,
			NotFound = 0x09,
			Unauthorized = 0x0A,
			Busy = 0x0B,
			Gateway = 0x0C,
			BadArgs = 0x0D,
		};

		/** @brief Default-constructs as Unspecified (0x00). */
		constexpr NackReason() = default;

		/** @brief Constructs a NackReason from a raw 8-bit code. */
		constexpr explicit NackReason(std::uint8_t raw_code)
			: reason_(static_cast<Reason>(raw_code)) {}

		/** @brief Constructs a NackReason from a Reason enumerator. */
		constexpr explicit NackReason(Reason r) : reason_(r) {}

		/** @brief Creates a NackReason from a raw 8-bit code. */
		static constexpr NackReason from_raw(std::uint8_t raw_code) {
			return NackReason(raw_code);
		}

		/** @brief Creates a NackReason from a Reason enumerator. */
		static constexpr NackReason from_reason(Reason r) {
			return NackReason(r);
		}

		static constexpr NackReason unspecified() {
			return from_reason(Reason::Unspecified);
		}
		static constexpr NackReason malformed() {
			return from_reason(Reason::Malformed);
		}
		static constexpr NackReason bad_section() {
			return from_reason(Reason::BadSection);
		}
		static constexpr NackReason bad_value() {
			return from_reason(Reason::BadValue);
		}
		static constexpr NackReason unsupported() {
			return from_reason(Reason::Unsupported);
		}
		static constexpr NackReason too_large() {
			return from_reason(Reason::TooLarge);
		}
		static constexpr NackReason timing() {
			return from_reason(Reason::Timing);
		}
		static constexpr NackReason security() {
			return from_reason(Reason::Security);
		}
		static constexpr NackReason no_resources() {
			return from_reason(Reason::NoResources);
		}
		static constexpr NackReason not_found() {
			return from_reason(Reason::NotFound);
		}
		static constexpr NackReason unauthorized() {
			return from_reason(Reason::Unauthorized);
		}
		static constexpr NackReason busy() {
			return from_reason(Reason::Busy);
		}
		static constexpr NackReason gateway() {
			return from_reason(Reason::Gateway);
		}
		static constexpr NackReason bad_args() {
			return from_reason(Reason::BadArgs);
		}

		/** @brief Returns the raw 8-bit reason code. */
		constexpr std::uint8_t raw() const {
			return static_cast<std::uint8_t>(reason_);
		}

		/** @brief Returns the typed Reason enumerator. */
		constexpr Reason reason() const {
			return reason_;
		}

		/** @brief Returns true if the reason is Unspecified (0x00). */
		constexpr bool is_unspecified() const {
			return reason_ == Reason::Unspecified;
		}

		friend constexpr bool operator==(NackReason lhs, NackReason rhs) {
			return lhs.reason_ == rhs.reason_;
		}

		friend constexpr bool operator!=(NackReason lhs, NackReason rhs) {
			return lhs.reason_ != rhs.reason_;
		}

		friend constexpr bool operator==(NackReason lhs, Reason rhs) {
			return lhs.reason_ == rhs;
		}

		friend constexpr bool operator==(Reason lhs, NackReason rhs) {
			return lhs == rhs.reason_;
		}

		friend constexpr bool operator!=(NackReason lhs, Reason rhs) {
			return lhs.reason_ != rhs;
		}

		friend constexpr bool operator!=(Reason lhs, NackReason rhs) {
			return lhs != rhs.reason_;
		}

	private:
		Reason reason_ = Reason::Unspecified;
	};

	static_assert(std::is_trivially_copyable_v<NackReason>);
	static_assert(std::is_standard_layout_v<NackReason>);
	static_assert(sizeof(NackReason) == sizeof(std::uint8_t));

	/**
	 * @brief Convert a Status to a NackReason.
	 * @param s The status to convert.
	 * @return The corresponding nack reason, or std::nullopt if the status is not convertible to a
	 * nack reason.
	 */
	constexpr NackReason to_nack_reason(Status s) {
		switch (s) {
			case Status::Truncated:
			case Status::BadLength:
			case Status::BadTag:
			case Status::BadBool:
				return NackReason::malformed();
			case Status::TypeMismatch:
				return NackReason::bad_args();
			case Status::ReservedBits:
			case Status::BadValue:
				return NackReason::bad_value();
			case Status::UnknownExtensionSection:
			case Status::UnknownSection:
				return NackReason::bad_section();
			case Status::Unsupported:
				return NackReason::unsupported();
			case Status::Security:
				return NackReason::security();
			case Status::NoResources:
				return NackReason::no_resources();
			case Status::NotFound:
				return NackReason::not_found();
			case Status::Unauthorized:
				return NackReason::unauthorized();
			case Status::Busy:
				return NackReason::busy();
			case Status::Ok:
			case Status::BufferFull:
			case Status::WouldBlock:
			case Status::TransportError:
				return NackReason::unspecified();
		}
		return NackReason::unspecified(); // unreachable; keeps compilers quiet
	}

} // namespace licom::types
