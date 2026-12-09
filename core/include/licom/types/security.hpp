#pragma once
#include "licom/helpers/wrap_sequence.hpp"
#include <cstdint>
#include <type_traits>

using licom::helpers::WrapSequence;

// This file contains security-related Licom types used in the wire protocol, local state, and API.

namespace licom::types {
	/**
	 * @brief Security policy type.
	 */
	enum class SecurityPolicy : std::uint8_t {
		None = 0,
		Integrity = 1,
		Authenticity = 2,
		Confidentiality = 3,
	};

	/**
	 * @brief 4-bit security suite identifier.
	 */
	struct SecuritySuite final {
		enum class Suite : std::uint8_t {
			Reserved0 = 0x0,
			Crc32Integrity = 0x1,
			ChaCha20Poly1305AuthOnly = 0x2,
			Aes128GmacAuthOnly = 0x3,
			ChaCha20Poly1305Aead = 0x4,
			Aes128GcmAead = 0x5,
			Reserved6 = 0x6,
			Reserved7 = 0x7,
			Reserved8 = 0x8,
			Reserved9 = 0x9,
			ReservedA = 0xA,
			ReservedB = 0xB,
			ReservedC = 0xC,
			ReservedD = 0xD,
			ReservedE = 0xE,
			ReservedF = 0xF,
		};

		constexpr SecuritySuite() = default;

		constexpr explicit SecuritySuite(std::uint8_t raw_bits)
			: suite_(static_cast<Suite>(raw_bits & 0x0Fu)) {}

		constexpr explicit SecuritySuite(Suite s)
			: suite_(static_cast<Suite>(static_cast<std::uint8_t>(s) & 0x0Fu)) {}

		static constexpr SecuritySuite from_raw(std::uint8_t raw_bits) {
			return SecuritySuite(raw_bits);
		}

		static constexpr SecuritySuite from_suite(Suite s) {
			return SecuritySuite(s);
		}

		static constexpr SecuritySuite null() {
			return from_suite(Suite::Reserved0);
		}
		static constexpr SecuritySuite crc32_integrity() {
			return from_suite(Suite::Crc32Integrity);
		}
		static constexpr SecuritySuite chacha20_poly1305_auth_only() {
			return from_suite(Suite::ChaCha20Poly1305AuthOnly);
		}
		static constexpr SecuritySuite aes128_gmac_auth_only() {
			return from_suite(Suite::Aes128GmacAuthOnly);
		}
		static constexpr SecuritySuite chacha20_poly1305_aead() {
			return from_suite(Suite::ChaCha20Poly1305Aead);
		}
		static constexpr SecuritySuite aes128_gcm_aead() {
			return from_suite(Suite::Aes128GcmAead);
		}

		constexpr std::uint8_t raw() const {
			return static_cast<std::uint8_t>(suite_);
		}

		constexpr Suite suite() const {
			return suite_;
		}

		constexpr SecurityPolicy policy() const {
			switch (suite_) {
				case Suite::Crc32Integrity:
					return SecurityPolicy::Integrity;
				case Suite::ChaCha20Poly1305AuthOnly:
				case Suite::Aes128GmacAuthOnly:
					return SecurityPolicy::Authenticity;
				case Suite::ChaCha20Poly1305Aead:
				case Suite::Aes128GcmAead:
					return SecurityPolicy::Confidentiality;
				default:
					return SecurityPolicy::None;
			}
		}

		constexpr std::size_t tag_length() const {
			switch (suite_) {
				case Suite::Crc32Integrity:
					return 4u;
				case Suite::ChaCha20Poly1305AuthOnly:
				case Suite::Aes128GmacAuthOnly:
				case Suite::ChaCha20Poly1305Aead:
				case Suite::Aes128GcmAead:
					return 16u;
				default:
					return 0u;
			}
		}

		constexpr bool is_null() const {
			return suite_ == Suite::Reserved0;
		}

		constexpr bool is_reserved() const {
			return policy() == SecurityPolicy::None;
		}

		constexpr bool is_known() const {
			return !is_reserved();
		}

		constexpr bool is_aead() const {
			return policy() == SecurityPolicy::Confidentiality;
		}

		friend constexpr bool operator==(SecuritySuite lhs, SecuritySuite rhs) {
			return lhs.suite_ == rhs.suite_;
		}
		friend constexpr bool operator!=(SecuritySuite lhs, SecuritySuite rhs) {
			return lhs.suite_ != rhs.suite_;
		}
		friend constexpr bool operator==(SecuritySuite lhs, Suite rhs) {
			return lhs.suite_ == rhs;
		}
		friend constexpr bool operator==(Suite lhs, SecuritySuite rhs) {
			return lhs == rhs.suite_;
		}
		friend constexpr bool operator!=(SecuritySuite lhs, Suite rhs) {
			return lhs.suite_ != rhs;
		}
		friend constexpr bool operator!=(Suite lhs, SecuritySuite rhs) {
			return lhs != rhs.suite_;
		}

	private:
		Suite suite_ = Suite::Reserved0;
	};

	using CryptoSequence = WrapSequence<std::uint32_t, struct CryptoSequenceTag>;

	static_assert(sizeof(SecuritySuite) == sizeof(std::uint8_t));
	static_assert(std::is_trivially_copyable_v<SecuritySuite>);
	static_assert(std::is_standard_layout_v<SecuritySuite>);

	static_assert(sizeof(CryptoSequence) == sizeof(std::uint32_t));
	static_assert(std::is_trivially_copyable_v<CryptoSequence>);
	static_assert(std::is_standard_layout_v<CryptoSequence>);

} // namespace licom::types
