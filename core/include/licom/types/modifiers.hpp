#pragma once

#include <cstdint>
#include <type_traits>

namespace licom::types {
	/**
	 * @brief Semantic type of a TIMING section (3-bit wire field).
	 */
	struct TimingType final {
		enum class Type : std::uint8_t {
			Timestamp = 0x0u,
			ExecutionDeadline = 0x1u,
			DeliveryDeadline = 0x2u,
			UpdateDeadline = 0x3u,
			Validity = 0x4u,
			RoundTripDeadline = 0x5u,		
		};

		constexpr TimingType() = default;
		constexpr explicit TimingType(std::uint8_t raw_code) : type_(static_cast<Type>(raw_code)) {}
		constexpr explicit TimingType(Type t) : type_(t) {}

		static constexpr TimingType from_raw(std::uint8_t raw_code) {
			return TimingType(raw_code);
		}
		static constexpr TimingType from_type(Type t) {
			return TimingType(t);
		}
		static constexpr TimingType timestamp() {
			return from_type(Type::Timestamp);
		}
		static constexpr TimingType execution_deadline() {
			return from_type(Type::ExecutionDeadline);
		}
		static constexpr TimingType delivery_deadline() {
			return from_type(Type::DeliveryDeadline);
		}
		static constexpr TimingType update_deadline() {
			return from_type(Type::UpdateDeadline);
		}
		static constexpr TimingType validity() {
			return from_type(Type::Validity);
		}

		constexpr std::uint8_t raw() const {
			return static_cast<std::uint8_t>(type_);
		}
		constexpr Type type() const {
			return type_;
		}

		friend constexpr bool operator==(TimingType a, TimingType b) {
			return a.type_ == b.type_;
		}
		friend constexpr bool operator!=(TimingType a, TimingType b) {
			return a.type_ != b.type_;
		}
		friend constexpr bool operator==(TimingType a, Type b) {
			return a.type_ == b;
		}
		friend constexpr bool operator==(Type a, TimingType b) {
			return a == b.type_;
		}
		friend constexpr bool operator!=(TimingType a, Type b) {
			return a.type_ != b;
		}
		friend constexpr bool operator!=(Type a, TimingType b) {
			return a != b.type_;
		}

	private:
		Type type_ = Type::Timestamp;
	};

	static_assert(std::is_trivially_copyable_v<TimingType>);
	static_assert(std::is_standard_layout_v<TimingType>);
	static_assert(sizeof(TimingType) == sizeof(std::uint8_t));

	/**
	 * @brief Extension set identifier (3-bit wire field).
	 */
	enum class VendorExtensionSet : std::uint8_t {
		// Official protocol extension set.
		Specification = 0u,
	};

	/**
	 * @brief Extension identifier (8-bit wire field).
	 */
	struct ExtensionType final {
		enum class Type : std::uint8_t {
			AuxData = 0x00u,
		};

		constexpr ExtensionType() = default;
		constexpr explicit ExtensionType(std::uint8_t raw_code)
			: type_(static_cast<Type>(raw_code)) {}
		constexpr explicit ExtensionType(Type t) : type_(t) {}

		static constexpr ExtensionType from_raw(std::uint8_t raw_code) {
			return ExtensionType(raw_code);
		}
		static constexpr ExtensionType from_type(Type t) {
			return ExtensionType(t);
		}
		static constexpr ExtensionType aux_data() {
			return from_type(Type::AuxData);
		}

		constexpr std::uint8_t raw() const {
			return static_cast<std::uint8_t>(type_);
		}
		constexpr Type type() const {
			return type_;
		}

		friend constexpr bool operator==(ExtensionType a, ExtensionType b) {
			return a.type_ == b.type_;
		}
		friend constexpr bool operator!=(ExtensionType a, ExtensionType b) {
			return a.type_ != b.type_;
		}
		friend constexpr bool operator==(ExtensionType a, Type b) {
			return a.type_ == b;
		}
		friend constexpr bool operator==(Type a, ExtensionType b) {
			return a == b.type_;
		}
		friend constexpr bool operator!=(ExtensionType a, Type b) {
			return a.type_ != b;
		}
		friend constexpr bool operator!=(Type a, ExtensionType b) {
			return a != b.type_;
		}

	private:
		Type type_ = Type::AuxData;
	};

	static_assert(std::is_trivially_copyable_v<ExtensionType>);
	static_assert(std::is_standard_layout_v<ExtensionType>);
	static_assert(sizeof(ExtensionType) == sizeof(std::uint8_t));
	static_assert(std::is_trivially_copyable_v<TimingType>);
	static_assert(std::is_standard_layout_v<TimingType>);
	static_assert(sizeof(TimingType) == sizeof(std::uint8_t));

} // namespace licom::types
