#include "licom/security/crc32.hpp"

#include <array>

#include "licom/helpers/endian.hpp"

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32

namespace licom::security {

	namespace {

		// Standard IEEE 802.3 CRC-32 reflected polynomial (0x04C11DB7 reversed = 0xEDB88320).
		// 16-entry nibble lookup table keeps flash footprint to 64 B.
		constexpr std::array<std::uint32_t, 16u> kCrc32NibbleTable = {
			0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu,
			0x76DC4190u, 0x6B6B51F4u, 0x4DB26158u, 0x5005713Cu,
			0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
			0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu,
		};

		[[nodiscard]] std::uint32_t crc32_update(std::uint32_t crc,
		                                         helpers::Span<const std::uint8_t> data) noexcept {
			for (std::size_t i = 0u; i < data.size(); ++i) {
				crc ^= data[i];
				crc = (crc >> 4u) ^ kCrc32NibbleTable[crc & 0x0Fu];
				crc = (crc >> 4u) ^ kCrc32NibbleTable[crc & 0x0Fu];
			}
			return crc;
		}

	} // namespace

	std::uint32_t crc32_ieee(helpers::Span<const std::uint8_t> prefix_aad,
	                         helpers::Span<const std::uint8_t> payload) noexcept {
		std::uint32_t crc = 0xFFFFFFFFu;
		crc = crc32_update(crc, prefix_aad);
		crc = crc32_update(crc, payload);
		return crc ^ 0xFFFFFFFFu;
	}

	std::uint32_t crc32_ieee(helpers::Span<const std::uint8_t> data) noexcept {
		return crc32_ieee(data, helpers::Span<const std::uint8_t>{});
	}

	Status write_crc32_tag(helpers::Span<const std::uint8_t> aad,
	                       helpers::Span<const std::uint8_t> payload,
	                       helpers::Span<std::uint8_t> tag_out) noexcept {
		if (tag_out.size() < kCrc32TagSize) {
			return Status::BufferFull;
		}
		const std::uint32_t crc = crc32_ieee(aad, payload);
		helpers::store_le32(tag_out.data(), crc);
		return Status::Ok;
	}

	bool verify_crc32_tag(helpers::Span<const std::uint8_t> aad,
	                      helpers::Span<const std::uint8_t> payload,
	                      helpers::Span<const std::uint8_t> tag) noexcept {
		if (tag.size() != kCrc32TagSize) {
			return false;
		}
		const std::uint32_t expected = crc32_ieee(aad, payload);
		const std::uint32_t actual = helpers::load_le32(tag.data());
		return expected == actual;
	}

} // namespace licom::security

#endif // LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32

