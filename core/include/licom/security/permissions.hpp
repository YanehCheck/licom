#pragma once

#if LICOM_ENABLE_KEY_PERMISSIONS

#include <cstdint>

namespace licom::security {

	struct KeyPermissions {
		std::uint32_t bits = 0u;

		constexpr KeyPermissions() = default;
		constexpr explicit KeyPermissions(std::uint32_t value) : bits(value) {}

		static constexpr KeyPermissions none() {
			return KeyPermissions(0u);
		}
		static constexpr KeyPermissions all() {
			return KeyPermissions(0xFFFFFFFFu);
		}

		constexpr std::uint32_t raw() const {
			return bits;
		}

		static constexpr KeyPermissions bit(std::uint8_t index) {
			return KeyPermissions(index < 32u ? (std::uint32_t{ 1 } << index) : 0u);
		}

		// Convenience for defining application-specific permissions (index 0..15 -> bits 16..31)
		static constexpr KeyPermissions app(std::uint8_t index) {
			return KeyPermissions(index < 16u ? (std::uint32_t{ 1 } << (16u + index)) : 0u);
		}

		constexpr bool is_empty() const {
			return bits == 0u;
		}

		// True if *this* key holds every permission in `required`.
		constexpr bool satisfies(KeyPermissions required) const {
			return (bits & required.bits) == required.bits;
		}

		// True if *this* key holds at least one permission in `mask`.
		constexpr bool has_any(KeyPermissions mask) const {
			return (bits & mask.bits) != 0u;
		}

		// Return a copy without the specified permissions.
		constexpr KeyPermissions without(KeyPermissions mask) const {
			return KeyPermissions(bits & ~mask.bits);
		}

		constexpr KeyPermissions operator|(KeyPermissions other) const {
			return KeyPermissions(bits | other.bits);
		}
		constexpr KeyPermissions operator&(KeyPermissions other) const {
			return KeyPermissions(bits & other.bits);
		}
		constexpr KeyPermissions operator~() const {
			return KeyPermissions(~bits);
		}
		constexpr KeyPermissions& operator|=(KeyPermissions other) {
			bits |= other.bits;
			return *this;
		}
		constexpr KeyPermissions& operator&=(KeyPermissions other) {
			bits &= other.bits;
			return *this;
		}
		constexpr bool operator==(KeyPermissions other) const {
			return bits == other.bits;
		}
		constexpr bool operator!=(KeyPermissions other) const {
			return bits != other.bits;
		}

		constexpr KeyPermissions& operator|=(std::uint32_t mask) {
			bits |= mask;
			return *this;
		}
		constexpr KeyPermissions& operator&=(std::uint32_t mask) {
			bits &= mask;
			return *this;
		}
	};

	constexpr KeyPermissions operator|(KeyPermissions lhs, std::uint32_t rhs) {
		return KeyPermissions(lhs.bits | rhs);
	}
	constexpr KeyPermissions operator|(std::uint32_t lhs, KeyPermissions rhs) {
		return KeyPermissions(lhs | rhs.bits);
	}
	constexpr KeyPermissions operator&(KeyPermissions lhs, std::uint32_t rhs) {
		return KeyPermissions(lhs.bits & rhs);
	}
	constexpr KeyPermissions operator&(std::uint32_t lhs, KeyPermissions rhs) {
		return KeyPermissions(lhs & rhs.bits);
	}
	constexpr bool operator==(KeyPermissions lhs, std::uint32_t rhs) {
		return lhs.bits == rhs;
	}
	constexpr bool operator==(std::uint32_t lhs, KeyPermissions rhs) {
		return lhs == rhs.bits;
	}
	constexpr bool operator!=(KeyPermissions lhs, std::uint32_t rhs) {
		return lhs.bits != rhs;
	}
	constexpr bool operator!=(std::uint32_t lhs, KeyPermissions rhs) {
		return lhs != rhs.bits;
	}

	namespace detail {
		template <unsigned Bit> [[nodiscard]] constexpr KeyPermissions make_app_perm() noexcept {
			static_assert(Bit < 16 && Bit >= 0, "LICOM_APP_PERM bit index must be in range 0..15");
			return KeyPermissions(std::uint32_t{ 1 } << (16u + Bit));
		}
	} // namespace detail

	namespace perms {
		// Built-in LiCoM permissions
		inline constexpr KeyPermissions Publish = KeyPermissions::bit(0);
		inline constexpr KeyPermissions Subscribe = KeyPermissions::bit(1);
		inline constexpr KeyPermissions Message = KeyPermissions::bit(2);
		inline constexpr KeyPermissions Rpc = KeyPermissions::bit(3);
		inline constexpr KeyPermissions RpcIntrospect = KeyPermissions::bit(4);
		inline constexpr KeyPermissions ParamRead = KeyPermissions::bit(5);
		inline constexpr KeyPermissions ParamWrite = KeyPermissions::bit(6);
		inline constexpr KeyPermissions ParamIntrospect = KeyPermissions::bit(7);
		inline constexpr KeyPermissions Diag = KeyPermissions::bit(8);
		inline constexpr KeyPermissions DiagReset = KeyPermissions::bit(9);
		inline constexpr KeyPermissions LeaseInspect = KeyPermissions::bit(10);
		inline constexpr KeyPermissions LeaseAcquire = KeyPermissions::bit(11);
		inline constexpr KeyPermissions LeasePreempt = KeyPermissions::bit(12);
		inline constexpr KeyPermissions Ota = KeyPermissions::bit(13);

		// Application-defined permissions
		inline constexpr KeyPermissions App0 = KeyPermissions::app(0);
		inline constexpr KeyPermissions App1 = KeyPermissions::app(1);
		inline constexpr KeyPermissions App2 = KeyPermissions::app(2);
		inline constexpr KeyPermissions App3 = KeyPermissions::app(3);
		inline constexpr KeyPermissions App4 = KeyPermissions::app(4);
		inline constexpr KeyPermissions App5 = KeyPermissions::app(5);
		inline constexpr KeyPermissions App6 = KeyPermissions::app(6);
		inline constexpr KeyPermissions App7 = KeyPermissions::app(7);
		inline constexpr KeyPermissions App8 = KeyPermissions::app(8);
		inline constexpr KeyPermissions App9 = KeyPermissions::app(9);
		inline constexpr KeyPermissions App10 = KeyPermissions::app(10);
		inline constexpr KeyPermissions App11 = KeyPermissions::app(11);
		inline constexpr KeyPermissions App12 = KeyPermissions::app(12);
		inline constexpr KeyPermissions App13 = KeyPermissions::app(13);
		inline constexpr KeyPermissions App14 = KeyPermissions::app(14);
		inline constexpr KeyPermissions App15 = KeyPermissions::app(15);

		// Handy composite presets
		inline constexpr KeyPermissions None = KeyPermissions::none();
		inline constexpr KeyPermissions All = KeyPermissions::all();
	} // namespace perms

} // namespace licom::security

/**
 * @brief Application-defined permission flag for bit @p bit (0..15 -> bits 16..31). Equivalent to
 * `licom::security::KeyPermissions::app(bit)`.
 * Uses a template helper to static_assert the range at compile time instead of
 * silently returning 0 via KeyPermissions::app().
 */
#define LICOM_MAKE_APP_PERM(bit) ::licom::security::detail::make_app_perm<(bit)>()

#endif // LICOM_ENABLE_KEY_PERMISSIONS
