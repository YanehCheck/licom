#pragma once

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32

#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"

namespace licom::security {

	/** @brief Size of the CRC-32 integrity tag in bytes. */
	inline constexpr std::size_t kCrc32TagSize = 4u;

	/**
	 * @brief Computes IEEE 802.3 CRC-32 (polynomial 0x04C11DB7) over @p prefix_aad followed
	 *        by @p payload.
	 */
	[[nodiscard]] std::uint32_t crc32_ieee(helpers::Span<const std::uint8_t> prefix_aad,
	                                       helpers::Span<const std::uint8_t> payload) noexcept;

	/** @brief Computes IEEE 802.3 CRC-32 over a single contiguous buffer. */
	[[nodiscard]] std::uint32_t crc32_ieee(helpers::Span<const std::uint8_t> data) noexcept;

	/**
	 * @brief Computes CRC-32 over @p aad + @p payload and writes the 4-byte LE tag to @p tag_out.
	 * @return Status::Ok, or Status::BufferFull if @p tag_out has fewer than 4 bytes.
	 */
	[[nodiscard]] Status write_crc32_tag(helpers::Span<const std::uint8_t> aad,
	                                       helpers::Span<const std::uint8_t> payload,
	                                       helpers::Span<std::uint8_t> tag_out) noexcept;

	/**
	 * @brief Verifies the 4-byte LE CRC-32 @p tag over @p aad + @p payload.
	 * @return true only if @p tag has size 4 and matches the computed CRC-32.
	 */
	[[nodiscard]] bool verify_crc32_tag(helpers::Span<const std::uint8_t> aad,
	                                    helpers::Span<const std::uint8_t> payload,
	                                    helpers::Span<const std::uint8_t> tag) noexcept;

} // namespace licom::security

#endif // LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32

