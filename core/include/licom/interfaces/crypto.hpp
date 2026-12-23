#pragma once

#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/types/security.hpp"

namespace licom::interfaces {

	/**
	 * @brief Transport-independent cryptographic backend interface.
	 * @details Implemented in backends/ (e.g., mbedTLS) or as a fake in tests.
	 *          Buffers are modified in-place to avoid dynamic allocation.
	 */
	class ICryptoBackend {
	public:
		virtual ~ICryptoBackend() = default;

		/** @brief Returns true if this backend implements @p suite. */
		[[nodiscard]] virtual bool supports(types::SecuritySuite suite) const = 0;

		/**
		 * @brief Authenticates (and encrypts, if AEAD) @p payload in-place.
		 * @param suite Security suite (0x2..0x5; CRC-32 is handled directly in core).
		 * @param key_id Pre-shared key identifier.
		 * @param nonce 12-byte (96-bit) nonce .
		 * @param aad 14-byte prefix (CommonHeader + SecuritySection header, Section 4.8.2).
		 * @param payload Plaintext sections buffer, encrypted in-place for AEAD suites.
		 * @param tag_out Output buffer of size @ref types::SecuritySuite::tag_length().
		 */
		[[nodiscard]] virtual Status seal(types::SecuritySuite suite, std::uint8_t key_id,
		                                  helpers::Span<const std::uint8_t> nonce,
		                                  helpers::Span<const std::uint8_t> aad,
		                                  helpers::Span<std::uint8_t> payload,
		                                  helpers::Span<std::uint8_t> tag_out) = 0;

		/**
		 * @brief Verifies @p tag (and decrypts @p payload in-place, if AEAD).
		 * @return Status::Ok only if the tag verified; callers must discard the frame otherwise.
		 */
		[[nodiscard]] virtual Status open(types::SecuritySuite suite, std::uint8_t key_id,
		                                  helpers::Span<const std::uint8_t> nonce,
		                                  helpers::Span<const std::uint8_t> aad,
		                                  helpers::Span<std::uint8_t> payload,
		                                  helpers::Span<const std::uint8_t> tag) = 0;
	};

} // namespace licom::interfaces
