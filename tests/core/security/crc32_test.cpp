#include <array>
#include <cstdint>

#include <gtest/gtest.h>

#include "licom/config.hpp"
#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32
#include "licom/security/crc32.hpp"
#endif

namespace {

#if LICOM_ENABLE_SECURITY && LICOM_ENABLE_SUITE_CRC32
	using licom::Status;
	using licom::helpers::Span;
	using licom::security::crc32_ieee;
	using licom::security::kCrc32TagSize;
	using licom::security::verify_crc32_tag;
	using licom::security::write_crc32_tag;

	TEST(Crc32, StandardIeeeVectors) {
		EXPECT_EQ(crc32_ieee(Span<const std::uint8_t>{}), 0x00000000u);

		const std::array<std::uint8_t, 9u> check{
			'1', '2', '3', '4', '5', '6', '7', '8', '9',
		};
		EXPECT_EQ(crc32_ieee(Span<const std::uint8_t>(check.data(), check.size())), 0xCBF43926u);

		// Split across AAD prefix and payload must produce the exact same CRC.
		EXPECT_EQ(crc32_ieee(Span<const std::uint8_t>(check.data(), 4u),
		                     Span<const std::uint8_t>(check.data() + 4u, 5u)),
		          0xCBF43926u);
	}

	TEST(Crc32, WriteAndVerifyTagGoldenAndTamper) {
		const std::array<std::uint8_t, 4u> aad{'1', '2', '3', '4'};
		const std::array<std::uint8_t, 5u> payload{'5', '6', '7', '8', '9'};

		std::array<std::uint8_t, 3u> too_small{};
		EXPECT_EQ(write_crc32_tag(Span<const std::uint8_t>(aad.data(), aad.size()),
		                          Span<const std::uint8_t>(payload.data(), payload.size()),
		                          Span<std::uint8_t>(too_small.data(), too_small.size())),
		          Status::BufferFull);

		std::array<std::uint8_t, kCrc32TagSize> tag{};
		EXPECT_EQ(write_crc32_tag(Span<const std::uint8_t>(aad.data(), aad.size()),
		                          Span<const std::uint8_t>(payload.data(), payload.size()),
		                          Span<std::uint8_t>(tag.data(), tag.size())),
		          Status::Ok);
		// 0xCBF43926 in little-endian:
		EXPECT_EQ(tag[0], 0x26u);
		EXPECT_EQ(tag[1], 0x39u);
		EXPECT_EQ(tag[2], 0xF4u);
		EXPECT_EQ(tag[3], 0xCBu);

		EXPECT_TRUE(verify_crc32_tag(Span<const std::uint8_t>(aad.data(), aad.size()),
		                             Span<const std::uint8_t>(payload.data(), payload.size()),
		                             Span<const std::uint8_t>(tag.data(), tag.size())));

		EXPECT_FALSE(verify_crc32_tag(Span<const std::uint8_t>(aad.data(), aad.size()),
		                              Span<const std::uint8_t>(payload.data(), payload.size()),
		                              Span<const std::uint8_t>(tag.data(), 3u)));

		auto tampered_payload = payload;
		tampered_payload[0] ^= 0x01u;
		EXPECT_FALSE(
			verify_crc32_tag(Span<const std::uint8_t>(aad.data(), aad.size()),
			                 Span<const std::uint8_t>(tampered_payload.data(), tampered_payload.size()),
			                 Span<const std::uint8_t>(tag.data(), tag.size())));
	}
#endif

} // namespace

