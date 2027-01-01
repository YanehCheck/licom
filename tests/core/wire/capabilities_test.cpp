#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>

#include "licom/config.hpp"
#include "licom/types/capabilities.hpp"

using namespace licom;
using namespace licom::types;
using namespace licom::wire;

TEST(Capabilities, FromConfigDefaultsAndOverrides) { // Uses the default configuration values from	licom/config.hpp.
	const Capabilities default_caps = Capabilities::from_config();

	if constexpr (config::kPriorityLevels == 1) {
		EXPECT_EQ(default_caps.plvl, 0u);
	}
	else if constexpr (config::kPriorityLevels == 2) {
		EXPECT_EQ(default_caps.plvl, 1u);
	}
	else if constexpr (config::kPriorityLevels == 4) {
		EXPECT_EQ(default_caps.plvl, 2u);
	}
	else if constexpr (config::kPriorityLevels == 8) {
		EXPECT_EQ(default_caps.plvl, 3u);
	}

	EXPECT_EQ(default_caps.tag, 0u);
	EXPECT_EQ(default_caps.sreq, SecurityPolicy::None);
	EXPECT_EQ(default_caps.spref, SecuritySuite{});
	EXPECT_EQ(default_caps.max_rx, static_cast<std::uint16_t>(config::kMaxMessageSize));

	Service expected_svc = Service::None;
	if constexpr (config::kTiming)
		expected_svc |= Service::Time;
	if constexpr (config::kRpc)
		expected_svc |= Service::Rpc;
	if constexpr (config::kParam)
		expected_svc |= Service::Param;
	if constexpr (config::kDiag)
		expected_svc |= Service::Diag;
	if constexpr (config::kLease)
		expected_svc |= Service::Lease;
	if constexpr (config::kOta)
		expected_svc |= Service::Ota;
	EXPECT_EQ(default_caps.services, expected_svc);

	if constexpr (config::kSecurity) {
		if constexpr (config::kSuiteCrc32) {
			EXPECT_TRUE(default_caps.supports_suite(SecuritySuite::crc32_integrity()));
		}
		if constexpr (config::kSuiteChaCha20Poly1305AuthOnly) {
			EXPECT_TRUE(default_caps.supports_suite(SecuritySuite::chacha20_poly1305_auth_only()));
		}
		if constexpr (config::kSuiteAes128GmacAuthOnly) {
			EXPECT_TRUE(default_caps.supports_suite(SecuritySuite::aes128_gmac_auth_only()));
		}
		if constexpr (config::kSuiteChaCha20Poly1305Aead) {
			EXPECT_TRUE(default_caps.supports_suite(SecuritySuite::chacha20_poly1305_aead()));
		}
		if constexpr (config::kSuiteAes128GcmAead) {
			EXPECT_TRUE(default_caps.supports_suite(SecuritySuite::aes128_gcm_aead()));
		}
	}
	else {
		EXPECT_EQ(default_caps.suite_mask, 0u);
	}

	const Capabilities custom_caps = Capabilities::from_config(
		1u, SecurityPolicy::Confidentiality, SecuritySuite::aes128_gcm_aead());
	EXPECT_EQ(custom_caps.tag, 1u);
	EXPECT_EQ(custom_caps.volatile_only, config::kVolatileStorage);
	EXPECT_EQ(custom_caps.sreq, SecurityPolicy::Confidentiality);
	EXPECT_EQ(custom_caps.spref, SecuritySuite::aes128_gcm_aead());
}

TEST(Capabilities, SuiteMaskHelpers) {
	Capabilities caps{};
	EXPECT_FALSE(caps.supports_suite(SecuritySuite::crc32_integrity()));
	EXPECT_FALSE(caps.supports_suite(SecuritySuite::Suite::Aes128GcmAead));

	caps.set_suite_supported(SecuritySuite::crc32_integrity(), true);
	EXPECT_TRUE(caps.supports_suite(SecuritySuite::crc32_integrity()));
	EXPECT_EQ(caps.suite_mask,
	          static_cast<std::uint16_t>(1u << SecuritySuite::crc32_integrity().raw()));

	const Capabilities updated = caps.with_suite(SecuritySuite::Suite::ChaCha20Poly1305Aead, true);
	EXPECT_FALSE(caps.supports_suite(SecuritySuite::chacha20_poly1305_aead()));
	EXPECT_TRUE(updated.supports_suite(SecuritySuite::crc32_integrity()));
	EXPECT_TRUE(updated.supports_suite(SecuritySuite::chacha20_poly1305_aead()));

	caps.set_suite_supported(SecuritySuite::crc32_integrity(), false);
	EXPECT_FALSE(caps.supports_suite(SecuritySuite::crc32_integrity()));
	EXPECT_EQ(caps.suite_mask, 0u);
}

TEST(Capabilities, ServiceFlagsAndOperators) {
	Service combined = Service::Time | Service::Rpc;
	combined |= Service::Diag;

	Capabilities caps{};
	caps.services = combined;

	EXPECT_TRUE(caps.has_service(Service::Time));
	EXPECT_TRUE(caps.has_service(Service::Rpc));
	EXPECT_TRUE(caps.has_service(Service::Diag));
	EXPECT_TRUE(caps.has_service(Service::Time | Service::Rpc));
	EXPECT_FALSE(caps.has_service(Service::Param));
	EXPECT_FALSE(caps.has_service(Service::Lease));
	EXPECT_FALSE(caps.has_service(Service::Time | Service::Param));

	caps.services = static_cast<Service>(static_cast<std::uint8_t>(caps.services) &
	                                     static_cast<std::uint8_t>(~Service::Rpc));
	EXPECT_FALSE(caps.has_service(Service::Rpc));
	EXPECT_TRUE(caps.has_service(Service::Time | Service::Diag));
}

TEST(Capabilities, MinimalDefaultsRoundTripAndBitPacking) {
	Capabilities in{};
	in.plvl = 0u;
	in.tag = 0u;
	in.sreq = SecurityPolicy::None;
	in.spref = SecuritySuite{};
	in.volatile_only = false;
	in.suite_mask = 0x0000u;
	in.max_rx = 0u;
	in.services = Service::None;

	const std::array<std::uint8_t, Capabilities::kSize> expected_bytes = { 0x00u, 0x00u, 0x00u,
		                                                                   0x00u, 0x00u, 0x00u,
		                                                                   0x00u, 0x00u };

	std::array<std::uint8_t, Capabilities::kSize> encoded{};
	Writer writer(encoded.data(), encoded.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(encoded, expected_bytes);

	Reader reader(encoded.data(), encoded.size());
	Capabilities out{};
	ASSERT_EQ(Capabilities::decode(reader, out), Status::Ok);
	EXPECT_EQ(in, out);
	EXPECT_EQ(out.plvl, 0u);
	EXPECT_EQ(out.tag, 0u);
	EXPECT_EQ(out.sreq, SecurityPolicy::None);
	EXPECT_EQ(out.spref, SecuritySuite{});
	EXPECT_FALSE(out.volatile_only);
	EXPECT_EQ(out.suite_mask, 0x0000u);
	EXPECT_EQ(out.max_rx, 0u);
	EXPECT_EQ(out.services, Service::None);
}

TEST(Capabilities, EncodeDecodeRoundTripAndBitPacking) {
	Capabilities in{};
	in.plvl = 2u;
	in.sreq = SecurityPolicy::Authenticity;
	in.spref = SecuritySuite::chacha20_poly1305_auth_only();
	in.volatile_only = true;
	in.suite_mask = 0x0016u; // suites 1, 2, 4
	in.max_rx = 1024u;
	in.tag = 0x42u;
	in.services = Service::Time | Service::Lease;

	// Verify expected 32-bit words (little-endian on wire):
	// word0:
	//   plvl (bits 0..1)   = 2 -> 0x02
	//   sreq (bits 2..3)   = 2 -> << 2  = 0x08
	//   spref (bits 4..7)  = 2 -> << 4  = 0x20
	//   V (bit 15)         = 1 -> << 15 = 0x8000
	//   suites (16..31)    = 0x0016 << 16 = 0x00160000
	//   => word0 = 0x0016802A
	// word1:
	//   max_rx (0..15)     = 1024 = 0x0400
	//   tag (16..23)       = 0x42 << 16 = 0x00420000
	//   services (24..31)  = (0x01 | 0x10) = 0x11 << 24 = 0x11000000
	//   => word1 = 0x11420400
	const std::array<std::uint8_t, Capabilities::kSize> expected_bytes = { 0x2Au, 0x80u, 0x16u,
		                                                                   0x00u, 0x00u, 0x04u,
		                                                                   0x42u, 0x11u };

	std::array<std::uint8_t, Capabilities::kSize> encoded{};
	Writer writer(encoded.data(), encoded.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(encoded, expected_bytes);

	Reader reader(encoded.data(), encoded.size());
	Capabilities out{};
	ASSERT_EQ(Capabilities::decode(reader, out), Status::Ok);
	EXPECT_EQ(in, out);
	EXPECT_EQ(out.plvl, 2u);
	EXPECT_EQ(out.sreq, SecurityPolicy::Authenticity);
	EXPECT_EQ(out.spref, SecuritySuite::chacha20_poly1305_auth_only());
	EXPECT_TRUE(out.volatile_only);
	EXPECT_EQ(out.suite_mask, 0x0016u);
	EXPECT_EQ(out.max_rx, 1024u);
	EXPECT_EQ(out.tag, 0x42u);
	EXPECT_EQ(out.services, Service::Time | Service::Lease);
}

TEST(Capabilities, TruncatedAndSmallBuffer) {
	const std::array<std::uint8_t, Capabilities::kSize - 1> short_bytes{};
	Reader reader(short_bytes.data(), short_bytes.size());
	Capabilities out{};
	EXPECT_EQ(Capabilities::decode(reader, out), Status::Truncated);

	std::array<std::uint8_t, Capabilities::kSize - 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(Capabilities{}.encode(writer), Status::BufferFull);
}

TEST(Capabilities, EqualityOperators) {
	Capabilities a{};
	a.max_rx = 256u;
	a.services = Service::Rpc;

	Capabilities b = a;
	EXPECT_EQ(a, b);
	EXPECT_FALSE(a != b);

	b.max_rx = 512u;
	EXPECT_NE(a, b);
	EXPECT_FALSE(a == b);
}
