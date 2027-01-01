#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "licom/config.hpp"
#include "licom/status.hpp"
#include "licom/types/security.hpp"
#include "licom/wire/reader.hpp"
#include "licom/wire/writer.hpp"

namespace licom::types {

	/**
	 * @brief Service capability flags mask.
	 */
	enum class Service : std::uint8_t {
		None = 0u,
		Time = 1u << 0,
		Rpc = 1u << 1,
		Param = 1u << 2,
		Diag = 1u << 3,
		Lease = 1u << 4,
		Ota = 1u << 5
	};

	constexpr Service operator|(Service a, Service b) {
		return static_cast<Service>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b));
	}

	constexpr Service operator&(Service a, Service b) {
		return static_cast<Service>(static_cast<std::uint8_t>(a) & static_cast<std::uint8_t>(b));
	}

	constexpr Service operator~(Service a) {
		return static_cast<Service>(~static_cast<std::uint8_t>(a));
	}

	constexpr Service& operator|=(Service& a, Service b) {
		a = a | b;
		return a;
	}

	constexpr Service& operator&=(Service& a, Service b) {
		a = a & b;
		return a;
	}

	/**
	 * @brief 64-bit node capabilities and requirements (8 bytes on the wire).
	 * @details Layout:
	 * - bytes 0-3 (32-bit word 0):
	 *   - bits 0-1: plvl (priority levels encoding)
	 *   - bits 2-3: sreq (required SecurityPolicy level)
	 *   - bits 4-7: spref (preferred Security Suite)
	 *   - bits 8-14: reserved (0)
	 *   - bit 15: V (1 if node does not use non-volatile memory)
	 *   - bits 16-31: suites (16-bit mask of supported security suites; bit N = suite N)
	 * - bytes 4-7 (32-bit word 1):
	 *   - bits 0-15: max_rx (u16; 0x0000..0x003F = no explicit limit, otherwise >= 64)
	 *   - bits 16-23: tag (u8 application-defined role/profile tag; 0x00 = generic/unassigned)
	 *   - bits 24-31: services (u8 bitmask: TIME=0, RPC=1, PARAM=2, DIAG=3, LEASE=4,
	 * OTA=5, 6..7=reserved)
	 */
	struct Capabilities {
		/** @brief Wire size of the capabilities field in bytes. */
		inline static constexpr std::size_t kSize = 8;

		/** @brief Priority level capability code (0..3). */
		std::uint8_t plvl = 0;

		/** @brief Minimum security policy required by the node. */
		SecurityPolicy sreq = SecurityPolicy::None;

		/** @brief Preferred security suite ID (4 bits; 0 = no preference). */
		SecuritySuite spref{};

		/** @brief True if the node does not utilize non-volatile memory (flag V). */
		bool volatile_only = false;

		/** @brief 16-bit mask of supported security suites (bit N = suite N). */
		std::uint16_t suite_mask = 0;

		/** @brief Maximum receive message size in bytes (0x0000..0x003F = no explicit limit). */
		std::uint16_t max_rx = 0;

		/** @brief Application-defined node role/profile tag (0x00 = generic/unassigned). */
		std::uint8_t tag = 0;

		/** @brief Supported higher-level services bitmask. */
		Service services = Service::None;

		/** @brief Returns true if the given security suite is marked supported in suite_mask. */
		constexpr bool supports_suite(SecuritySuite suite) const {
			const std::uint8_t id = suite.raw();
			return id < 16u && ((suite_mask >> id) & 1u) != 0u;
		}

		/** @brief Returns true if the given suite enumerator is marked supported in suite_mask. */
		constexpr bool supports_suite(SecuritySuite::Suite suite) const {
			return supports_suite(SecuritySuite::from_suite(suite));
		}

		/** @brief Sets or clears support for the given security suite in suite_mask. */
		constexpr void set_suite_supported(SecuritySuite suite, bool supported = true) {
			const std::uint8_t id = suite.raw();
			if (id < 16u) {
				const std::uint16_t bit = static_cast<std::uint16_t>(1u << id);
				if (supported) {
					suite_mask = static_cast<std::uint16_t>(suite_mask | bit);
				}
				else {
					suite_mask = static_cast<std::uint16_t>(suite_mask & ~bit);
				}
			}
		}

		/** @brief Sets or clears support for the given suite enumerator in suite_mask. */
		constexpr void set_suite_supported(SecuritySuite::Suite suite, bool supported = true) {
			set_suite_supported(SecuritySuite::from_suite(suite), supported);
		}

		/** @brief Returns a copy of Capabilities with support for suite enabled. */
		constexpr Capabilities with_suite(SecuritySuite suite, bool supported = true) const {
			Capabilities copy = *this;
			copy.set_suite_supported(suite, supported);
			return copy;
		}

		/** @brief Returns a copy of Capabilities with support for suite enabled. */
		constexpr Capabilities with_suite(SecuritySuite::Suite suite, bool supported = true) const {
			return with_suite(SecuritySuite::from_suite(suite), supported);
		}

		/** @brief Returns true if all requested service flag(s) are set. */
		constexpr bool has_service(Service service_flag) const {
			return (services & service_flag) == service_flag;
		}

		/**
		 * @brief Builds Capabilities from compile-time configuration in config.hpp.
		 * @param node_tag Application-defined node role/profile tag (0x00 = generic/unassigned).
		 * @param min_policy Minimum required SecurityPolicy.
		 * @param preferred_suite Preferred SecuritySuite (0x0 for no preference).
		 * @return Populated Capabilities struct.
		 */
		[[nodiscard]] static constexpr Capabilities
		from_config(std::uint8_t node_tag = 0, SecurityPolicy min_policy = SecurityPolicy::None,
		            SecuritySuite preferred_suite = {}) {
			Service svc = Service::None;
			if constexpr (config::kTiming) {
				svc |= Service::Time;
			}
			if constexpr (config::kRpc) {
				svc |= Service::Rpc;
			}
			if constexpr (config::kParam) {
				svc |= Service::Param;
			}
			if constexpr (config::kDiag) {
				svc |= Service::Diag;
			}
			if constexpr (config::kLease) {
				svc |= Service::Lease;
			}
			if constexpr (config::kOta) {
				svc |= Service::Ota;
			}

			std::uint8_t encoded_plvl = 0;
			if constexpr (config::kPriorityLevels == 2) {
				encoded_plvl = 1;
			}
			else if constexpr (config::kPriorityLevels == 4) {
				encoded_plvl = 2;
			}
			else if constexpr (config::kPriorityLevels == 8) {
				encoded_plvl = 3;
			}

			std::uint16_t suites = 0;
			if constexpr (config::kSecurity) {
				if constexpr (config::kSuiteCrc32) {
					suites = static_cast<std::uint16_t>(
						suites | (1u << SecuritySuite::crc32_integrity().raw()));
				}
				if constexpr (config::kSuiteChaCha20Poly1305AuthOnly) {
					suites = static_cast<std::uint16_t>(
						suites | (1u << SecuritySuite::chacha20_poly1305_auth_only().raw()));
				}
				if constexpr (config::kSuiteAes128GmacAuthOnly) {
					suites = static_cast<std::uint16_t>(
						suites | (1u << SecuritySuite::aes128_gmac_auth_only().raw()));
				}
				if constexpr (config::kSuiteChaCha20Poly1305Aead) {
					suites = static_cast<std::uint16_t>(
						suites | (1u << SecuritySuite::chacha20_poly1305_aead().raw()));
				}
				if constexpr (config::kSuiteAes128GcmAead) {
					suites = static_cast<std::uint16_t>(
						suites | (1u << SecuritySuite::aes128_gcm_aead().raw()));
				}
			}

			const std::uint16_t rx_limit = (config::kMaxMessageSize >= config::kMinMessageSize &&
			                                config::kMaxMessageSize <= 65535u)
			                                   ? static_cast<std::uint16_t>(config::kMaxMessageSize)
					: static_cast<std::uint16_t>(0);

			Capabilities caps{};
			caps.plvl = encoded_plvl;
			caps.sreq = min_policy;
			caps.spref = preferred_suite;
			caps.volatile_only = config::kVolatileStorage;
			caps.suite_mask = suites;
			caps.max_rx = rx_limit;
			caps.tag = node_tag;
			caps.services = svc;
			return caps;
		}

		/**
		 * @brief Decodes capabilities from the reader.
		 * @param in Byte reader positioned at the capabilities field.
		 * @param out Output capabilities populated on success; unspecified on failure.
		 * @return Status::Ok on success, or Status::Truncated if fewer than kSize bytes remain.
		 */
		[[nodiscard]] static Status decode(wire::Reader& in, Capabilities& out);

		/**
		 * @brief Encodes capabilities into the writer.
		 * @param out Byte writer with space for at least kSize bytes.
		 * @return Status::Ok on success, or Status::BufferFull if writing fails.
		 */
		[[nodiscard]] Status encode(wire::Writer& out) const;

		friend constexpr bool operator==(const Capabilities& a, const Capabilities& b) {
			return a.plvl == b.plvl && a.sreq == b.sreq && a.spref == b.spref &&
			       a.volatile_only == b.volatile_only && a.suite_mask == b.suite_mask &&
			       a.max_rx == b.max_rx && a.tag == b.tag && a.services == b.services;
		}

		friend constexpr bool operator!=(const Capabilities& a, const Capabilities& b) {
			return !(a == b);
		}
	};

	static_assert(std::is_trivially_copyable_v<Capabilities>);
	static_assert(std::is_standard_layout_v<Capabilities>);

} // namespace licom::types
