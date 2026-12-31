#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <array>

#include "licom/types/security.hpp"
#include "licom/wire/sections.hpp"
#include "licom/wire/reader.hpp"
#include "licom/wire/writer.hpp"

using namespace licom;
using namespace licom::helpers;
using namespace licom::wire;
using namespace licom::types;

// SECURITY -----------------------------------------------------------------------

TEST(SecuritySection, SimpleExample) {
	// Byte 0: stype 0x0 (upper nibble) | suite 0x5 (AES-128-GCM AEAD, lower nibble) -> 0x05
	// Byte 1: key_id -> 0x2A
	const std::uint8_t bytes[SecuritySection::kSize] = { 0x05u, 0x2Au, 0x01u,
		                                                       0x02u, 0x03u, 0x04u };

	Reader reader(bytes, sizeof bytes);
	SecuritySection section{};
	ASSERT_EQ(SecuritySection::decode(reader, section), Status::Ok);
	EXPECT_EQ(section.suite, SecuritySuite::aes128_gcm_aead());
	EXPECT_EQ(section.key_id, 0x2Au);
	EXPECT_EQ(section.crypto_seq.raw(), 0x04030201u);

	std::uint8_t encoded[SecuritySection::kSize] = {};
	Writer writer(encoded, sizeof encoded);
	ASSERT_EQ(section.encode(writer), Status::Ok);
	EXPECT_EQ(std::memcmp(encoded, bytes, sizeof bytes), 0);
}

TEST(SecuritySection, Truncated) {
	const std::uint8_t bytes[SecuritySection::kSize - 1] = {};
	Reader reader(bytes, sizeof bytes);
	SecuritySection section{};
	EXPECT_EQ(SecuritySection::decode(reader, section), Status::Truncated);
}

TEST(SecuritySection, EncodeIntoSmallBufferFails) {
	std::uint8_t buffer[SecuritySection::kSize - 1] = {};
	Writer writer(buffer, sizeof buffer);
	EXPECT_EQ(SecuritySection{}.encode(writer), Status::BufferFull);
}

TEST(SecuritySection, UpperNibbleSectionTypeAndSuiteRoundTrip) {
	for (unsigned s = 0; s < 16u; ++s) {
		for (unsigned key : { 0x00u, 0x01u, 0x7Fu, 0xFFu }) {
			for (std::uint32_t seq :
			     { 0x00000000u, 0x000000FFu, 0x0000FFFFu, 0x80000000u, 0xFFFFFFFFu }) {
				SecuritySection in{};
				in.suite = SecuritySuite::from_raw(static_cast<std::uint8_t>(s));
				in.key_id = static_cast<std::uint8_t>(key);
				in.crypto_seq = CryptoSequence(seq);

				std::uint8_t buffer[SecuritySection::kSize] = {};
				Writer writer(buffer, sizeof buffer);
				ASSERT_EQ(in.encode(writer), Status::Ok);
				EXPECT_EQ(buffer[0] & 0xF0u, SecuritySection::kSectionTypeBits);
				EXPECT_EQ(buffer[0] & 0x0Fu, s);

				Reader reader(buffer, sizeof buffer);
				SecuritySection out{};
				ASSERT_EQ(SecuritySection::decode(reader, out), Status::Ok);
				EXPECT_EQ(in, out);
			}
		}
	}
}

TEST(SecuritySection, DecodeMasksHighNibbleOfFirstByte) {
	// Even if upper nibble bits are set on the wire, decode masks the lower 4 bits for suite.
	const std::uint8_t bytes[SecuritySection::kSize] = { 0xF2u, 0x10u, 0x00u,
		                                                       0x00u, 0x00u, 0x01u };

	Reader reader(bytes, sizeof bytes);
	SecuritySection out{};
	ASSERT_EQ(SecuritySection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.suite, SecuritySuite::chacha20_poly1305_auth_only());
	EXPECT_EQ(out.key_id, 0x10u);
	EXPECT_EQ(out.crypto_seq.raw(), 0x01000000u);
}

TEST(SecuritySection, EqualityOperators) {
	SecuritySection a{};
	a.suite = SecuritySuite::crc32_integrity();
	a.key_id = 3u;
	a.crypto_seq = CryptoSequence(10u);

	SecuritySection b = a;
	EXPECT_EQ(a, b);
	EXPECT_FALSE(a != b);

	b.key_id = 4u;
	EXPECT_NE(a, b);
	EXPECT_FALSE(a == b);
}

// ACK -----------------------------------------------------------------------

TEST(AckSection, PositiveAckRoundTrip) {
	// Byte 0: stype 0x1 (0x10) | reserved 0 | N=0 -> 0x10
	// Byte 1: reason -> 0x00 (must be 0 when N=0)
	// Bytes 2..3: seq -> 0x34, 0x12 (little-endian: 0x1234)
	const std::uint8_t bytes[AckSection::kSize] = { 0x10u, 0x00u, 0x34u, 0x12u };

	Reader reader(bytes, sizeof bytes);
	AckSection section{};
	ASSERT_EQ(AckSection::decode(reader, section), Status::Ok);
	EXPECT_FALSE(section.nack);
	EXPECT_EQ(section.reason.raw(), 0u);
	EXPECT_EQ(section.seq.raw(), 0x1234u);

	std::uint8_t encoded[AckSection::kSize] = {};
	Writer writer(encoded, sizeof encoded);
	ASSERT_EQ(section.encode(writer), Status::Ok);
	EXPECT_EQ(std::memcmp(encoded, bytes, sizeof bytes), 0);
}

TEST(AckSection, EncodePositiveAckClearsNonZeroReason) {
	AckSection in{};
	in.nack = false;
	in.reason = NackReason(0x07u);
	in.seq = SequenceNumber(0x0005u);

	std::uint8_t buffer[AckSection::kSize] = {};
	Writer writer(buffer, sizeof buffer);
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(buffer[0], 0x10u);
	EXPECT_EQ(buffer[1], 0x00u);
}

TEST(AckSection, NegativeAckRoundTrip) {
	AckSection in{};
	in.nack = true;
	in.reason = NackReason(0x03u);
	in.seq = SequenceNumber(0xABCDu);

	std::uint8_t buffer[AckSection::kSize] = {};
	Writer writer(buffer, sizeof buffer);
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(buffer[0], 0x11u);
	EXPECT_EQ(buffer[1], 0x03u);

	Reader reader(buffer, sizeof buffer);
	AckSection out{};
	ASSERT_EQ(AckSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(in, out);
	EXPECT_TRUE(out.nack);
	EXPECT_EQ(out.reason.raw(), 0x03u);
	EXPECT_EQ(out.seq.raw(), 0xABCDu);
}

TEST(AckSection, TruncatedAndSmallBuffer) {
	const std::uint8_t short_bytes[AckSection::kSize - 1] = {};
	Reader reader(short_bytes, sizeof short_bytes);
	AckSection out{};
	EXPECT_EQ(AckSection::decode(reader, out), Status::Truncated);

	std::uint8_t small_buf[AckSection::kSize - 1] = {};
	Writer writer(small_buf, sizeof small_buf);
	EXPECT_EQ(AckSection{}.encode(writer), Status::BufferFull);
}

// SOLICITATION -----------------------------------------------------------------------

TEST(SolicitationSection, DiscoveryRoundTrip) {
	const std::uint8_t bytes[SolicitationSection::kHeaderSize] = { 0x20u, 0x00u, 0xFFu, 0xFFu };

	Reader reader(bytes, sizeof bytes);
	SolicitationSection out{};
	ASSERT_EQ(SolicitationSection::decode(reader, out), Status::Ok);
	EXPECT_FALSE(out.probe);
	EXPECT_EQ(out.target_id, NodeId::broadcast());
	EXPECT_TRUE(out.payload.empty());
	EXPECT_EQ(out.payload.size(), 0u);

	std::uint8_t encoded[SolicitationSection::kHeaderSize] = {};
	Writer writer(encoded, sizeof encoded);
	ASSERT_EQ(out.encode(writer), Status::Ok);
	EXPECT_EQ(std::memcmp(encoded, bytes, sizeof bytes), 0);
}

TEST(SolicitationSection, ProbeRoundTripWithPayload) {
	const std::uint8_t uid[6] = { 0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u };

	SolicitationSection in{};
	in.probe = true;
	in.target_id = NodeId(0x0042u);
	in.payload = Span<const std::uint8_t>(uid, sizeof uid);

	std::uint8_t buffer[SolicitationSection::kHeaderSize + sizeof uid] = {};
	Writer writer(buffer, sizeof buffer);
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(buffer[0], 0x21u); // stype 0x2 | P=1
	EXPECT_EQ(buffer[1], static_cast<std::uint8_t>(sizeof uid));
	EXPECT_EQ(std::memcmp(buffer + SolicitationSection::kHeaderSize, uid, sizeof uid), 0);

	Reader reader(buffer, sizeof buffer);
	SolicitationSection out{};
	ASSERT_EQ(SolicitationSection::decode(reader, out), Status::Ok);
	EXPECT_TRUE(out.probe);
	EXPECT_EQ(out.target_id.raw(), 0x0042u);
	ASSERT_EQ(out.payload.size(), sizeof uid);
	EXPECT_EQ(std::memcmp(out.payload.data(), uid, sizeof uid), 0);
}

TEST(SolicitationSection, DecodeTruncatedHeaderAndPayload) {
	const std::uint8_t short_header[SolicitationSection::kHeaderSize - 1] = { 0x20u, 0x00u, 0x01u };
	Reader hdr_reader(short_header, sizeof short_header);
	SolicitationSection out{};
	EXPECT_EQ(SolicitationSection::decode(hdr_reader, out), Status::Truncated);

	// Probe with length=4, but only 2 payload bytes present.
	const std::uint8_t truncated_payload[SolicitationSection::kHeaderSize + 2] = { 0x21u, 0x04u,
		                                                                           0x00u, 0x00u,
		                                                                           0xAAu, 0xBBu };
	Reader payload_reader(truncated_payload, sizeof truncated_payload);
	EXPECT_EQ(SolicitationSection::decode(payload_reader, out), Status::Truncated);
}

TEST(SolicitationSection, DecodeRejectsInvalidFlagAndLengthCombinations) {
	// P=0 with non-zero length
	const std::uint8_t discovery_with_len[SolicitationSection::kHeaderSize + 1] = { 0x20u, 0x01u,
		                                                                            0x00u, 0x00u,
		                                                                            0xAAu };
	Reader r1(discovery_with_len, sizeof discovery_with_len);
	SolicitationSection out{};
	EXPECT_EQ(SolicitationSection::decode(r1, out), Status::BadValue);

	// P=1 with zero length
	const std::uint8_t probe_zero_len[SolicitationSection::kHeaderSize] = { 0x21u, 0x00u, 0x00u,
		                                                                    0x00u };
	Reader r2(probe_zero_len, sizeof probe_zero_len);
	EXPECT_EQ(SolicitationSection::decode(r2, out), Status::BadValue);
}

TEST(SolicitationSection, EncodeRejectsInvalidFlagPayloadAndSmallBuffer) {
	const std::uint8_t byte = 0x55u;

	SolicitationSection bad_discovery{};
	bad_discovery.probe = false;
	bad_discovery.payload = Span<const std::uint8_t>(&byte, 1u);
	std::uint8_t buf[16] = {};
	Writer w1(buf, sizeof buf);
	EXPECT_EQ(bad_discovery.encode(w1), Status::BadValue);

	SolicitationSection bad_probe{};
	bad_probe.probe = true;
	bad_probe.payload = Span<const std::uint8_t>{};
	Writer w2(buf, sizeof buf);
	EXPECT_EQ(bad_probe.encode(w2), Status::BadValue);

	SolicitationSection valid_probe{};
	valid_probe.probe = true;
	valid_probe.payload = Span<const std::uint8_t>(&byte, 1u);
	Writer small_writer(buf, SolicitationSection::kHeaderSize);
	EXPECT_EQ(valid_probe.encode(small_writer), Status::BufferFull);
}

// ADVERTISEMENT -----------------------------------------------------------------------

TEST(AdvertisementSection, EncodeDecodeRoundTripWithPayload) {
	const std::uint8_t uid[8] = { 0xA1u, 0xB2u, 0xC3u, 0xD4u, 0xE5u, 0xF6u, 0x07u, 0x18u };

	Capabilities caps{};
	caps.plvl = 3u;
	caps.tag = 0u;
	caps.sreq = SecurityPolicy::Authenticity;
	caps.spref = SecuritySuite::aes128_gcm_aead();
	caps.volatile_only = false;
	caps.suite_mask = 0x0022u;
	caps.max_rx = 1472u;
	caps.services = Service::Time | Service::Rpc;

	AdvertisementSection in{};
	in.ver = config::kProtocolVersionMajor;
	in.ttl_in_seconds = true;
	in.ttl = 500u;
	in.capabilities = caps;
	in.payload = Span<const std::uint8_t>(uid, sizeof uid);

	std::array<std::uint8_t, AdvertisementSection::kHeaderSize + sizeof uid> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);

	// Byte 0: stype 0x3 (0x30) | ver 0x1 (<< 1 = 0x02) | U=1 (0x01) -> 0x33
	EXPECT_EQ(buf[0], 0x33u);
	EXPECT_EQ(buf[1], static_cast<std::uint8_t>(sizeof uid));

	Reader reader(buf.data(), buf.size());
	AdvertisementSection out{};
	ASSERT_EQ(AdvertisementSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.ver, 0x1u);
	EXPECT_TRUE(out.ttl_in_seconds);
	EXPECT_EQ(out.ttl, 500u);
	EXPECT_EQ(out.capabilities, caps);
	ASSERT_EQ(out.payload.size(), sizeof uid);
	EXPECT_EQ(std::memcmp(out.payload.data(), uid, sizeof uid), 0);
}

TEST(AdvertisementSection, MillisecondTtlAndVerMasking) {
	Capabilities caps{};
	caps.max_rx = 256u;

	AdvertisementSection in{};
	in.ver = 0x0Fu; // should mask to 3 bits (0x07)
	in.ttl_in_seconds = false;
	in.ttl = 2500u;
	in.capabilities = caps;

	std::array<std::uint8_t, AdvertisementSection::kHeaderSize> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);

	// stype 0x3 (0x30) | ver 0x7 (<< 1 = 0x0E) | U=0 (0x00) -> 0x3E
	EXPECT_EQ(buf[0], 0x3Eu);
	EXPECT_EQ(buf[1], 0x00u);

	Reader reader(buf.data(), buf.size());
	AdvertisementSection out{};
	ASSERT_EQ(AdvertisementSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.ver, 0x07u);
	EXPECT_FALSE(out.ttl_in_seconds);
	EXPECT_EQ(out.ttl, 2500u);
	EXPECT_TRUE(out.payload.empty());
}

TEST(AdvertisementSection, TruncatedHeaderPayloadAndSmallBuffer) {
	const std::array<std::uint8_t, AdvertisementSection::kHeaderSize - 1> short_hdr{};
	Reader r_hdr(short_hdr.data(), short_hdr.size());
	AdvertisementSection out{};
	EXPECT_EQ(AdvertisementSection::decode(r_hdr, out), Status::Truncated);

	// Header declares length=4, but provides only 2 payload bytes.
	std::array<std::uint8_t, AdvertisementSection::kHeaderSize + 2> truncated_payload{};
	truncated_payload[0] = 0x32u;
	truncated_payload[1] = 4u;
	truncated_payload[12] = 0x11u;
	truncated_payload[13] = 0x22u;
	Reader r_pay(truncated_payload.data(), truncated_payload.size());
	EXPECT_EQ(AdvertisementSection::decode(r_pay, out), Status::Truncated);

	const std::uint8_t payload_bytes[2] = { 0xAAu, 0xBBu };
	AdvertisementSection in{};
	in.payload = Span<const std::uint8_t>(payload_bytes, sizeof payload_bytes);
	std::array<std::uint8_t, AdvertisementSection::kHeaderSize + 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(in.encode(writer), Status::BufferFull);
}

TEST(AdvertisementSection, ExactByteLayoutForTtlAndCapabilities) {
	Capabilities caps{};
	caps.plvl = 1u;
	caps.sreq = SecurityPolicy::None;
	caps.spref = SecuritySuite{};
	caps.volatile_only = false;
	caps.suite_mask = 0x0000u;
	caps.max_rx = 0u;
	caps.tag = 0x02u;
	caps.services = Service::None;

	AdvertisementSection in{};
	in.ver = 1u;
	in.ttl_in_seconds = false;
	in.ttl = 0x1234u;
	in.capabilities = caps;

	// Byte 0: 0x30 | (1 << 1) | 0 = 0x32
	// Byte 1: length = 0x00
	// Bytes 2..3: ttl = 0x34, 0x12
	// Bytes 4..7 (word0): plvl=1 -> 0x01, 0x00, 0x00, 0x00
	// Bytes 8..11 (word1): max_rx=0, tag=0x02, services=0 -> 0x00, 0x00, 0x02, 0x00
	const std::array<std::uint8_t, AdvertisementSection::kHeaderSize> expected = {
		0x32u, 0x00u, 0x34u, 0x12u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u
	};

	std::array<std::uint8_t, AdvertisementSection::kHeaderSize> encoded{};
	Writer writer(encoded.data(), encoded.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(encoded, expected);

	Reader reader(encoded.data(), encoded.size());
	AdvertisementSection out{};
	ASSERT_EQ(AdvertisementSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.ver, 1u);
	EXPECT_FALSE(out.ttl_in_seconds);
	EXPECT_EQ(out.ttl, 0x1234u);
	EXPECT_EQ(out.capabilities, caps);
}

TEST(AdvertisementSection, RoundTripWithFromConfigCapabilities) {
	const std::uint8_t node_uid[4] = { 0xDEu, 0xADu, 0xBEu, 0xEFu };

	AdvertisementSection in{};
	in.ver = config::kProtocolVersionMajor;
	in.ttl_in_seconds = true;
	in.ttl = 60u;
	in.capabilities = Capabilities::from_config();
	in.payload = Span<const std::uint8_t>(node_uid, sizeof node_uid);

	std::array<std::uint8_t, AdvertisementSection::kHeaderSize + sizeof node_uid> wire_buf{};
	Writer writer(wire_buf.data(), wire_buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);

	Reader reader(wire_buf.data(), wire_buf.size());
	AdvertisementSection out{};
	ASSERT_EQ(AdvertisementSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.ver, in.ver);
	EXPECT_EQ(out.ttl_in_seconds, in.ttl_in_seconds);
	EXPECT_EQ(out.ttl, in.ttl);
	EXPECT_EQ(out.capabilities, in.capabilities);
	EXPECT_EQ(out.capabilities.volatile_only, config::kVolatileStorage);
	ASSERT_EQ(out.payload.size(), sizeof node_uid);
	EXPECT_EQ(std::memcmp(out.payload.data(), node_uid, sizeof node_uid), 0);
}

// SUBSCRIBE -----------------------------------------------------------------------

TEST(SubscribeSection, SubscribeAndUnsubscribeRoundTrip) {
	SubscribeSection sub{};
	sub.unsubscribe = false;
	sub.topic_id = TopicId(0x0102u);

	std::array<std::uint8_t, SubscribeSection::kSize> buf{};
	Writer w_sub(buf.data(), buf.size());
	ASSERT_EQ(sub.encode(w_sub), Status::Ok);
	EXPECT_EQ(buf[0], 0x40u);

	Reader r_sub(buf.data(), buf.size());
	SubscribeSection out_sub{};
	ASSERT_EQ(SubscribeSection::decode(r_sub, out_sub), Status::Ok);
	EXPECT_EQ(out_sub, sub);

	SubscribeSection unsub{};
	unsub.unsubscribe = true;
	unsub.topic_id = TopicId(0x0102u);

	Writer w_unsub(buf.data(), buf.size());
	ASSERT_EQ(unsub.encode(w_unsub), Status::Ok);
	EXPECT_EQ(buf[0], 0x41u);

	Reader r_unsub(buf.data(), buf.size());
	SubscribeSection out_unsub{};
	ASSERT_EQ(SubscribeSection::decode(r_unsub, out_unsub), Status::Ok);
	EXPECT_EQ(out_unsub, unsub);
	EXPECT_NE(out_sub, out_unsub);
}

TEST(SubscribeSection, TruncatedAndSmallBuffer) {
	const std::array<std::uint8_t, SubscribeSection::kSize - 1> short_bytes{};
	Reader reader(short_bytes.data(), short_bytes.size());
	SubscribeSection out{};
	EXPECT_EQ(SubscribeSection::decode(reader, out), Status::Truncated);

	std::array<std::uint8_t, SubscribeSection::kSize - 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(SubscribeSection{}.encode(writer), Status::BufferFull);
}

// PUBLISH -----------------------------------------------------------------------

TEST(PublishSection, EncodeDecodeRoundTripWithPayload) {
	const std::uint8_t data[4] = { 0x11u, 0x22u, 0x33u, 0x44u };

	PublishSection in{};
	in.topic_id = TopicId(0x007Bu);
	in.payload = Span<const std::uint8_t>(data, sizeof data);

	std::array<std::uint8_t, PublishSection::kHeaderSize + sizeof data> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	EXPECT_EQ(buf[0], 0x50u);
	EXPECT_EQ(std::memcmp(buf.data() + PublishSection::kHeaderSize, data, sizeof data), 0);

	Reader reader(buf.data(), buf.size());
	PublishSection out{};
	ASSERT_EQ(PublishSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.topic_id, in.topic_id);
	ASSERT_EQ(out.payload.size(), sizeof data);
	EXPECT_EQ(std::memcmp(out.payload.data(), data, sizeof data), 0);
}

TEST(PublishSection, EmptyPayloadRoundTrip) {
	PublishSection in{};
	in.topic_id = TopicId(0x0001u);

	std::array<std::uint8_t, PublishSection::kHeaderSize> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);

	Reader reader(buf.data(), buf.size());
	PublishSection out{};
	ASSERT_EQ(PublishSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.topic_id, in.topic_id);
	EXPECT_TRUE(out.payload.empty());
}

TEST(PublishSection, TruncatedHeaderPayloadAndSmallBuffer) {
	const std::array<std::uint8_t, PublishSection::kHeaderSize - 1> short_hdr{};
	Reader r_hdr(short_hdr.data(), short_hdr.size());
	PublishSection out{};
	EXPECT_EQ(PublishSection::decode(r_hdr, out), Status::Truncated);

	// Header claims length=4, only 1 byte present.
	const std::array<std::uint8_t, PublishSection::kHeaderSize + 1> truncated_payload = {
		0x50u, 0x04u, 0x00u, 0x01u, 0x00u, 0xAAu
	};
	Reader r_pay(truncated_payload.data(), truncated_payload.size());
	EXPECT_EQ(PublishSection::decode(r_pay, out), Status::Truncated);

	const std::uint8_t data[2] = { 0xAAu, 0xBBu };
	PublishSection in{};
	in.payload = Span<const std::uint8_t>(data, sizeof data);
	std::array<std::uint8_t, PublishSection::kHeaderSize + 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(in.encode(writer), Status::BufferFull);
}

// REQUEST -----------------------------------------------------------------------

TEST(RequestSection, EncodeDecodeRoundTripWithPayload) {
	const std::uint8_t body[3] = { 0x0Au, 0x0Bu, 0x0Cu };

	RequestSection in{};
	in.srv = static_cast<ApplicationService>(0x3u);
	in.tx_id = TransactionId(0x55u);
	in.endpoint_id = EndpointId(0x0102u);
	in.payload = Span<const std::uint8_t>(body, sizeof body);

	std::array<std::uint8_t, RequestSection::kHeaderSize + sizeof body> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	// Byte 0: stype 0x6 (0x60) | (srv 0x3 << 1 = 0x06) -> 0x66
	EXPECT_EQ(buf[0], 0x66u);
	EXPECT_EQ(buf[1], 0x55u);
	EXPECT_EQ(std::memcmp(buf.data() + RequestSection::kHeaderSize, body, sizeof body), 0);

	Reader reader(buf.data(), buf.size());
	RequestSection out{};
	ASSERT_EQ(RequestSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.srv, in.srv);
	EXPECT_EQ(out.tx_id, in.tx_id);
	EXPECT_EQ(out.endpoint_id, in.endpoint_id);
	ASSERT_EQ(out.payload.size(), sizeof body);
	EXPECT_EQ(std::memcmp(out.payload.data(), body, sizeof body), 0);
}

TEST(RequestSection, TruncatedAndSmallBuffer) {
	const std::array<std::uint8_t, RequestSection::kHeaderSize - 1> short_hdr{};
	Reader r_hdr(short_hdr.data(), short_hdr.size());
	RequestSection out{};
	EXPECT_EQ(RequestSection::decode(r_hdr, out), Status::Truncated);

	// length = 2, only 1 byte available
	const std::array<std::uint8_t, RequestSection::kHeaderSize + 1> truncated_payload = {
		0x60u, 0x01u, 0x02u, 0x00u, 0x00u, 0x00u, 0xAAu
	};
	Reader r_pay(truncated_payload.data(), truncated_payload.size());
	EXPECT_EQ(RequestSection::decode(r_pay, out), Status::Truncated);

	const std::uint8_t body[2] = { 0x01u, 0x02u };
	RequestSection in{};
	in.payload = Span<const std::uint8_t>(body, sizeof body);
	std::array<std::uint8_t, RequestSection::kHeaderSize + 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(in.encode(writer), Status::BufferFull);
}

// RESPONSE -----------------------------------------------------------------------

TEST(ResponseSection, EncodeDecodeRoundTripAndStatus) {
	const std::uint8_t body[2] = { 0xEEu, 0xFFu };

	ResponseSection in{};
	in.srv = static_cast<ApplicationService>(0x2u);
	in.tx_id = TransactionId(0x77u);
	in.status = ResponseStatus::ok();
	in.payload = Span<const std::uint8_t>(body, sizeof body);

	std::array<std::uint8_t, ResponseSection::kHeaderSize + sizeof body> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	// Byte 0: stype 0x7 (0x70) | (srv 0x2 << 1 = 0x04) -> 0x74
	EXPECT_EQ(buf[0], 0x74u);
	EXPECT_EQ(buf[1], 0x77u);
	EXPECT_EQ(buf[4], 0x00u);

	Reader reader(buf.data(), buf.size());
	ResponseSection out{};
	ASSERT_EQ(ResponseSection::decode(reader, out), Status::Ok);
	EXPECT_EQ(out.srv, in.srv);
	EXPECT_EQ(out.tx_id, in.tx_id);
	EXPECT_TRUE(out.status.is_ok());
	EXPECT_EQ(out.status.raw(), 0u);
	ASSERT_EQ(out.payload.size(), sizeof body);
	EXPECT_EQ(std::memcmp(out.payload.data(), body, sizeof body), 0);

	in.status = ResponseStatus(0x12u);
	Writer writer_err(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer_err), Status::Ok);
	Reader reader_err(buf.data(), buf.size());
	ASSERT_EQ(ResponseSection::decode(reader_err, out), Status::Ok);
	EXPECT_FALSE(out.status.is_ok());
	EXPECT_EQ(out.status.raw(), 0x12u);
}

TEST(ResponseSection, TruncatedAndSmallBuffer) {
	const std::array<std::uint8_t, ResponseSection::kHeaderSize - 1> short_hdr{};
	Reader r_hdr(short_hdr.data(), short_hdr.size());
	ResponseSection out{};
	EXPECT_EQ(ResponseSection::decode(r_hdr, out), Status::Truncated);

	const std::uint8_t body[2] = { 0x01u, 0x02u };
	ResponseSection in{};
	in.payload = Span<const std::uint8_t>(body, sizeof body);
	std::array<std::uint8_t, ResponseSection::kHeaderSize + 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(in.encode(writer), Status::BufferFull);
}

// TIMING -----------------------------------------------------------------------

TEST(TimingSection, EncodeDecodeRoundTripAndUnitFlag) {
	TimingSection us_sec{};
	us_sec.time_in_seconds = false;
	us_sec.ttype = static_cast<TimingType>(2u);
	us_sec.time = 1500u;

	std::array<std::uint8_t, TimingSection::kSize> buf{};
	Writer w_us(buf.data(), buf.size());
	ASSERT_EQ(us_sec.encode(w_us), Status::Ok);
	// 0x80 | (0 << 3) | 2 = 0x82
	EXPECT_EQ(buf[0], 0x82u);

	Reader r_us(buf.data(), buf.size());
	TimingSection out_us{};
	ASSERT_EQ(TimingSection::decode(r_us, out_us), Status::Ok);
	EXPECT_EQ(out_us, us_sec);
	EXPECT_FALSE(out_us.time_in_seconds);

	TimingSection s_sec{};
	s_sec.time_in_seconds = true;
	s_sec.ttype = static_cast<TimingType>(5u);
	s_sec.time = 0x12345678u;

	Writer w_s(buf.data(), buf.size());
	ASSERT_EQ(s_sec.encode(w_s), Status::Ok);
	// 0x80 | (1 << 3) | 5 = 0x8D
	EXPECT_EQ(buf[0], 0x8Du);

	Reader r_s(buf.data(), buf.size());
	TimingSection out_s{};
	ASSERT_EQ(TimingSection::decode(r_s, out_s), Status::Ok);
	EXPECT_EQ(out_s, s_sec);
	EXPECT_TRUE(out_s.time_in_seconds);
}

TEST(TimingSection, TruncatedAndSmallBuffer) {
	const std::array<std::uint8_t, TimingSection::kSize - 1> short_bytes{};
	Reader reader(short_bytes.data(), short_bytes.size());
	TimingSection out{};
	EXPECT_EQ(TimingSection::decode(reader, out), Status::Truncated);

	std::array<std::uint8_t, TimingSection::kSize - 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(TimingSection{}.encode(writer), Status::BufferFull);
}

// EXTENSION -----------------------------------------------------------------------

TEST(ExtensionSection, EncodeDecodeRoundTripWithPayload) {
	const std::uint8_t aux[3] = { 0x01u, 0x02u, 0x03u };

	ExtensionSection in{};
	in.critical = true;
	in.vend = static_cast<VendorExtensionSet>(2u);
	in.etype = ExtensionType::aux_data();
	in.payload = Span<const std::uint8_t>(aux, sizeof aux);

	std::array<std::uint8_t, ExtensionSection::kHeaderSize + sizeof aux> buf{};
	Writer writer(buf.data(), buf.size());
	ASSERT_EQ(in.encode(writer), Status::Ok);
	// 0xF0 | (2 << 1) | 1 = 0xF5
	EXPECT_EQ(buf[0], 0xF5u);
	EXPECT_EQ(buf[1], ExtensionType::aux_data().raw());

	Reader reader(buf.data(), buf.size());
	ExtensionSection out{};
	ASSERT_EQ(ExtensionSection::decode(reader, out), Status::Ok);
	EXPECT_TRUE(out.critical);
	EXPECT_EQ(out.vend, static_cast<VendorExtensionSet>(2u));
	EXPECT_EQ(out.etype, ExtensionType::Type::AuxData);
	ASSERT_EQ(out.payload.size(), sizeof aux);
	EXPECT_EQ(std::memcmp(out.payload.data(), aux, sizeof aux), 0);
}

TEST(ExtensionSection, TruncatedHeaderPayloadAndSmallBuffer) {
	const std::array<std::uint8_t, ExtensionSection::kHeaderSize - 1> short_hdr{};
	Reader r_hdr(short_hdr.data(), short_hdr.size());
	ExtensionSection out{};
	EXPECT_EQ(ExtensionSection::decode(r_hdr, out), Status::Truncated);

	// length = 2, only 1 byte available
	const std::array<std::uint8_t, ExtensionSection::kHeaderSize + 1> truncated_payload = {
		0xF0u, 0x00u, 0x02u, 0x00u, 0xAAu
	};
	Reader r_pay(truncated_payload.data(), truncated_payload.size());
	EXPECT_EQ(ExtensionSection::decode(r_pay, out), Status::Truncated);

	const std::uint8_t aux[2] = { 0xAAu, 0xBBu };
	ExtensionSection in{};
	in.payload = Span<const std::uint8_t>(aux, sizeof aux);
	std::array<std::uint8_t, ExtensionSection::kHeaderSize + 1> small_buf{};
	Writer writer(small_buf.data(), small_buf.size());
	EXPECT_EQ(in.encode(writer), Status::BufferFull);
}
