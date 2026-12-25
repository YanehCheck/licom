#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

#if LICOM_ENABLE_SECURITY

namespace licom::helpers {

	/** @brief Size of the 96-bit AEAD/Auth-Only nonce in bytes. */
	inline constexpr std::size_t kNonceSize = 12u;

	/** @brief Size of the AAD prefix in bytes: CommonHeader (8 B) + SECURITY header (6 B). */
	inline constexpr std::size_t kAadSize = 14u;

	/**
	 * @brief Builds the 96-bit nonce in @p out:
	 *        send (2 B LE) || dest (2 B LE) || epoch (1 B) || 0x000000 (3 B) || crypto_seq (4 B LE).
	 * @return Status::Ok, or Status::BufferFull if @p out has fewer than kNonceSize bytes.
	 */
	[[nodiscard]] Status write_nonce96(Span<std::uint8_t> out, types::NodeId sender,
	                                   types::NodeId dest, types::RestartEpoch epoch,
	                                   types::CryptoSequence crypto_seq) noexcept;

	/** @brief Convenience helper returning a 12-byte nonce array. */
	[[nodiscard]] std::array<std::uint8_t, kNonceSize>
	build_nonce96(types::NodeId sender, types::NodeId dest, types::RestartEpoch epoch,
	              types::CryptoSequence crypto_seq) noexcept;

} // namespace licom::helpers

#endif // LICOM_ENABLE_SECURITY

