#include <cstddef>
#include <cstdint>
#include <gtest/gtest.h>

#include "licom/types/security.hpp"

using namespace licom::types;

TEST(SecuritySuite, DefaultAndFactoryHelpers) {
	constexpr SecuritySuite default_suite{};
	EXPECT_EQ(default_suite.raw(), 0x0u);
	EXPECT_EQ(default_suite.suite(), SecuritySuite::Suite::Reserved0);
	EXPECT_EQ(default_suite.policy(), SecurityPolicy::None);
	EXPECT_EQ(default_suite.tag_length(), 0u);
	EXPECT_TRUE(default_suite.is_reserved());
	EXPECT_FALSE(default_suite.is_known());
	EXPECT_FALSE(default_suite.is_aead());

	EXPECT_EQ(SecuritySuite::crc32_integrity(), SecuritySuite::Suite::Crc32Integrity);
	EXPECT_EQ(SecuritySuite::crc32_integrity().policy(), SecurityPolicy::Integrity);
	EXPECT_EQ(SecuritySuite::crc32_integrity().tag_length(), 4u);

	EXPECT_EQ(SecuritySuite::chacha20_poly1305_auth_only().policy(), SecurityPolicy::Authenticity);
	EXPECT_EQ(SecuritySuite::chacha20_poly1305_auth_only().tag_length(), 16u);

	EXPECT_EQ(SecuritySuite::aes128_gmac_auth_only().policy(), SecurityPolicy::Authenticity);
	EXPECT_EQ(SecuritySuite::aes128_gmac_auth_only().tag_length(), 16u);

	EXPECT_EQ(SecuritySuite::chacha20_poly1305_aead().policy(), SecurityPolicy::Confidentiality);
	EXPECT_EQ(SecuritySuite::chacha20_poly1305_aead().tag_length(), 16u);
	EXPECT_TRUE(SecuritySuite::chacha20_poly1305_aead().is_aead());

	EXPECT_EQ(SecuritySuite::aes128_gcm_aead().policy(), SecurityPolicy::Confidentiality);
	EXPECT_EQ(SecuritySuite::aes128_gcm_aead().tag_length(), 16u);
	EXPECT_TRUE(SecuritySuite::aes128_gcm_aead().is_aead());
}

TEST(SecuritySuite, FourBitMaskingAndEquality) {
	constexpr SecuritySuite masked = SecuritySuite::from_raw(0xABu);
	EXPECT_EQ(masked.raw(), 0x0Bu);
	EXPECT_EQ(masked.suite(), SecuritySuite::Suite::ReservedB);
	EXPECT_TRUE(masked.is_reserved());

	for (unsigned raw = 0; raw < 16u; ++raw) {
		const SecuritySuite s = SecuritySuite::from_raw(static_cast<std::uint8_t>(raw));
		EXPECT_EQ(s.raw(), raw);
		EXPECT_EQ(s.is_known(), !s.is_reserved()) << "raw=" << raw;
		EXPECT_EQ(s.is_aead(), s.policy() == SecurityPolicy::Confidentiality) << "raw=" << raw;
		EXPECT_TRUE(s == s.suite());
		EXPECT_TRUE(s.suite() == s);
	}
}

static_assert(SecuritySuite::aes128_gcm_aead().is_aead());
static_assert(SecuritySuite::aes128_gcm_aead().tag_length() == 16u);
static_assert(SecuritySuite::crc32_integrity().tag_length() == 4u);
static_assert(SecuritySuite::from_raw(0x09u).is_reserved());
