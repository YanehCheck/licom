#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>

#include "licom/wire/message.hpp"

using namespace licom;
using namespace licom::helpers;
using namespace licom::wire;
using namespace licom::types;

namespace {

	Span<const std::uint8_t> as_span(const std::uint8_t* data, std::size_t size) {
		return Span<const std::uint8_t>(data, size);
	}

} // namespace

TEST(Message, SimpleBroadcastPublish) {
	const std::uint8_t bytes[] = {
		0xFFu, 0xFFu,              // dest = 0xFFFF
		0x07u, 0x00u,              // send = 0x0007
		0x34u, 0x12u,              // seq = 0x1234
		0x05u,                     // epoch = 5
		0x03u,                     // reserved 0, A=0, prio=3
		0x50u, 0x04u, 0x00u,       // PUBLISH, len = 4
		0x02u, 0x01u,              // topic_id = 0x0102
		0x00u, 0x00u, 0x80u, 0x3Fu // 1.0f LE
	};

	MessageView view{};
	ASSERT_EQ(MessageView::parse(as_span(bytes, sizeof(bytes)), view), Status::Ok);
	EXPECT_EQ(view.header.destination, NodeId::broadcast());
	EXPECT_EQ(view.header.sender, NodeId(0x0007u));
	EXPECT_EQ(view.header.sequence, SequenceNumber(0x1234u));
	EXPECT_EQ(view.header.epoch, RestartEpoch(5u));
	EXPECT_FALSE(view.header.ack_requested);
	EXPECT_EQ(view.header.priority, Priority::normal());
	EXPECT_FALSE(view.has_security);
	EXPECT_EQ(view.aad.size(), CommonHeader::kSize);
	EXPECT_TRUE(view.tag.empty());

	SectionIterator it(view.sections);
	ParsedSection sec{};
	ASSERT_FALSE(it.done());
	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_EQ(sec.type, SectionType::Publish);

	const PublishSection* pub = sec.as_publish();
	ASSERT_NE(pub, nullptr);
	EXPECT_EQ(pub->topic_id, TopicId(0x0102u));
	ASSERT_EQ(pub->payload.size(), 4u);
	const std::uint8_t expected_payload[] = { 0x00u, 0x00u, 0x80u, 0x3Fu };
	EXPECT_EQ(std::memcmp(pub->payload.data(), expected_payload, 4u), 0);
	EXPECT_TRUE(it.done());
}

TEST(Message, AckWithExtension) {
	const std::uint8_t bytes[] = {
		0x07u, 0x00u,                    // dest = 0x0007
		0x09u, 0x00u,                    // send = 0x0009
		0x42u, 0x00u,                    // seq = 0x0042
		0x02u,                           // epoch = 2
		0x03u,                           // prio = 3
		0xF0u, 0x00u, 0x05u, 0x00u,      // EXTENSION, vend=0, C=0, etype=0, len=5
		'H',   'e',   'l',   'l',   'o', // "Hello"
		0x10u, 0x00u, 0x34u, 0x12u       // ACK, N=0, reason=0, seq=0x1234
	};

	MessageView view{};
	ASSERT_EQ(MessageView::parse(as_span(bytes, sizeof(bytes)), view), Status::Ok);
	EXPECT_FALSE(view.has_security);

	SectionIterator it(view.sections);
	ParsedSection sec{};

	ASSERT_EQ(it.next(sec), Status::Ok);
	const ExtensionSection* ext = sec.as_extension();
	ASSERT_NE(ext, nullptr);
	EXPECT_FALSE(ext->critical);
	ASSERT_EQ(ext->payload.size(), 5u);
	EXPECT_EQ(std::memcmp(ext->payload.data(), "Hello", 5u), 0);

	ASSERT_EQ(it.next(sec), Status::Ok);
	const AckSection* ack = sec.as_ack();
	ASSERT_NE(ack, nullptr);
	EXPECT_FALSE(ack->nack);
	EXPECT_EQ(ack->seq, SequenceNumber(0x1234u));
	EXPECT_TRUE(it.done());
}

TEST(Message, ComplexMultiSectionRoundTrip) {
	std::uint8_t buf[128] = {};
	MessageBuilder builder(Span<std::uint8_t>(buf, sizeof(buf)));

	CommonHeader hdr{};
	hdr.destination = NodeId(0x0002u);
	hdr.sender = NodeId(0x0001u);
	hdr.sequence = SequenceNumber(0x00AAu);
	hdr.epoch = RestartEpoch(7u);
	hdr.ack_requested = true;
	hdr.priority = Priority::high();

	AckSection ack{};
	ack.nack = false;
	ack.seq = SequenceNumber(0x0099u);

	TimingSection timing{};
	timing.time_in_seconds = false;
	timing.ttype = TimingType::timestamp();
	timing.time = 123456u;

	const std::uint8_t payload[] = { 0xDEu, 0xADu, 0xBEu, 0xEFu };
	PublishSection pub{};
	pub.topic_id = TopicId(0x0010u);
	pub.payload = as_span(payload, sizeof(payload));

	ASSERT_EQ(builder.write_header(hdr), Status::Ok);
	ASSERT_EQ(builder.write_section(ack), Status::Ok);
	ASSERT_EQ(builder.write_section(timing), Status::Ok);
	ASSERT_EQ(builder.write_section(pub), Status::Ok);
	ASSERT_TRUE(builder.ok());

	MessageView view{};
	ASSERT_EQ(MessageView::parse(builder.written(), view), Status::Ok);
	EXPECT_EQ(view.header, hdr);

	SectionIterator it(view.sections);
	ParsedSection sec{};

	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_ack(), nullptr);
	EXPECT_EQ(*sec.as_ack(), ack);

	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_timing(), nullptr);
	EXPECT_EQ(*sec.as_timing(), timing);

	ASSERT_EQ(it.next(sec), Status::Ok);
	ASSERT_NE(sec.as_publish(), nullptr);
	EXPECT_EQ(sec.as_publish()->topic_id, pub.topic_id);
	ASSERT_EQ(sec.as_publish()->payload.size(), sizeof(payload));
	EXPECT_EQ(std::memcmp(sec.as_publish()->payload.data(), payload, sizeof(payload)), 0);
	EXPECT_TRUE(it.done());
}

TEST(Message, HeaderOnlyNoSectionsIsValid) {
	const std::uint8_t bytes[CommonHeader::kSize] = { 0x02u, 0x00u, 0x01u, 0x00u,
		                                              0x01u, 0x00u, 0x00u, 0x03u };

	MessageView view{};
	ASSERT_EQ(MessageView::parse(as_span(bytes, sizeof(bytes)), view), Status::Ok);
	EXPECT_TRUE(view.sections.empty());
	EXPECT_TRUE(view.tag.empty());

	SectionIterator it(view.sections);
	EXPECT_TRUE(it.done());
}

TEST(Message, SecuritySectionUnencryptedSlicesAadSectionsAndTag) {
	constexpr std::size_t kTagLen = 16u;
	std::uint8_t buf[128] = {};
	MessageBuilder builder(Span<std::uint8_t>(buf, sizeof(buf)));

	CommonHeader hdr{};
	hdr.destination = NodeId(0x0005u);
	hdr.sender = NodeId(0x0004u);
	hdr.sequence = SequenceNumber(0x0010u);
	hdr.epoch = RestartEpoch(1u);
	hdr.priority = Priority::normal();

	SecuritySection sec_hdr{};
	sec_hdr.suite = SecuritySuite::aes128_gcm_aead();
	sec_hdr.key_id = 0x2Au;
	sec_hdr.crypto_seq = CryptoSequence(0x01020304u);

	SubscribeSection sub{};
	sub.unsubscribe = false;
	sub.topic_id = TopicId(0x0042u);

	ASSERT_EQ(builder.write_header(hdr), Status::Ok);
	ASSERT_EQ(builder.write_security(sec_hdr), Status::Ok);
	ASSERT_EQ(builder.write_section(sub), Status::Ok);

	// Append dummy 16-byte tag manually.
	const std::size_t body_end = builder.size();
	for (std::size_t i = 0; i < kTagLen; ++i) {
		buf[body_end + i] = static_cast<std::uint8_t>(0xA0u + i);
	}
	const std::size_t total_len = body_end + kTagLen;

	MessageView view{};
	ASSERT_EQ(MessageView::parse(as_span(buf, total_len), view, kTagLen), Status::Ok);
	ASSERT_TRUE(view.has_security);
	EXPECT_EQ(view.security, sec_hdr);
	EXPECT_EQ(view.aad.size(), CommonHeader::kSize + SecuritySection::kSize);
	EXPECT_EQ(view.sections.size(), SubscribeSection::kSize);
	ASSERT_EQ(view.tag.size(), kTagLen);
	EXPECT_EQ(view.tag[0], 0xA0u);
	EXPECT_EQ(view.tag[kTagLen - 1u], static_cast<std::uint8_t>(0xA0u + kTagLen - 1u));

	SectionIterator it(view.sections);
	ParsedSection parsed{};
	ASSERT_EQ(it.next(parsed), Status::Ok);
	ASSERT_NE(parsed.as_subscribe(), nullptr);
	EXPECT_EQ(*parsed.as_subscribe(), sub);
	EXPECT_TRUE(it.done());
}

TEST(Message, SecuritySectionMissingOrShortTagFails) {
	constexpr std::size_t kExpectedTagLen = 16u;
	const std::size_t len = CommonHeader::kSize + SecuritySection::kSize + (kExpectedTagLen - 1u);
	std::uint8_t buf[64] = {};
	buf[7] = 0x03u; // valid header flags
	buf[8] = 0x05u; // stype=0x0 SECURITY, suite=0x5

	MessageView view{};
	EXPECT_EQ(MessageView::parse(as_span(buf, len), view, kExpectedTagLen), Status::Truncated);
}

TEST(Message, TruncatedHeaderFailsAtEveryLength) {
	const std::uint8_t bytes[CommonHeader::kSize] = { 0xFFu, 0xFFu, 0x01u, 0x00u,
		                                              0x00u, 0x00u, 0x00u, 0x03u };

	for (std::size_t len = 0; len < CommonHeader::kSize; ++len) {
		MessageView view{};
		EXPECT_EQ(MessageView::parse(as_span(bytes, len), view), Status::Truncated);
	}
}

TEST(Message, TruncatedSecuritySectionFails) {
	// Valid header + only 5 bytes of the 6-byte SECURITY section.
	const std::uint8_t bytes[CommonHeader::kSize + SecuritySection::kSize - 1u] = {
		0xFFu, 0xFFu, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x05u, 0x01u, 0x00u, 0x00u, 0x00u
	};

	MessageView view{};
	EXPECT_EQ(MessageView::parse(as_span(bytes, sizeof(bytes)), view, 16u), Status::Truncated);
}

TEST(Message, ReservedSectionTypesRejected) {
	for (std::uint8_t stype = 0x9u; stype <= 0xEu; ++stype) {
		const std::uint8_t section_bytes[] = { static_cast<std::uint8_t>(stype << 4u), 0x00u, 0x00u,
			                                   0x00u };
		SectionIterator it(as_span(section_bytes, sizeof(section_bytes)));
		ParsedSection out{};
		EXPECT_EQ(it.next(out), Status::UnknownSection);
	}
}

TEST(Message, SecondSecuritySectionRejected) {
	const std::uint8_t section_bytes[SecuritySection::kSize] = { 0x05u, 0x01u, 0x00u,
		                                                         0x00u, 0x00u, 0x00u };
	SectionIterator it(as_span(section_bytes, sizeof(section_bytes)));
	ParsedSection out{};
	EXPECT_EQ(it.next(out), Status::UnknownSection);
}

TEST(Message, ParseWithSuiteTagDerivesTagLength) {
	std::uint8_t
		crc_buf[CommonHeader::kSize + SecuritySection::kSize + SubscribeSection::kSize + 4u] = {};
	MessageBuilder crc_builder(Span<std::uint8_t>(crc_buf, sizeof(crc_buf)));
	ASSERT_EQ(crc_builder.write_header(CommonHeader{}), Status::Ok);
	SecuritySection crc_sec{};
	crc_sec.suite = SecuritySuite::crc32_integrity();
	ASSERT_EQ(crc_builder.write_security(crc_sec), Status::Ok);
	ASSERT_EQ(crc_builder.write_section(SubscribeSection{}), Status::Ok);

	MessageView view{};
	ASSERT_EQ(MessageView::parse_with_suite_tag(as_span(crc_buf, sizeof(crc_buf)), view),
	          Status::Ok);
	ASSERT_TRUE(view.has_security);
	EXPECT_EQ(view.sections.size(), SubscribeSection::kSize);
	EXPECT_EQ(view.tag.size(), 4u);

	// Fewer than the 4-byte CRC-32 tag remaining fails.
	EXPECT_EQ(MessageView::parse_with_suite_tag(
				  as_span(crc_buf, CommonHeader::kSize + SecuritySection::kSize + 3u), view),
	          Status::Truncated);

	// Unsecured message passes through identically.
	const std::uint8_t plain[CommonHeader::kSize] = { 0xFFu, 0xFFu, 0x01u, 0x00u,
		                                              0x00u, 0x00u, 0x00u, 0x03u };
	ASSERT_EQ(MessageView::parse_with_suite_tag(as_span(plain, sizeof(plain)), view), Status::Ok);
	EXPECT_FALSE(view.has_security);
	EXPECT_TRUE(view.tag.empty());
}

TEST(Message, ParseWithSuiteTagRejectsReservedSuite) {
	std::uint8_t bad_buf[CommonHeader::kSize + SecuritySection::kSize + 16u] = {};
	bad_buf[7] = 0x03u;
	bad_buf[8] = 0x06u; // stype=0x0 SECURITY, suite=0x6 reserved

	MessageView view{};
	EXPECT_EQ(MessageView::parse_with_suite_tag(as_span(bad_buf, sizeof(bad_buf)), view),
	          Status::BadValue);
}

TEST(Message, UnalignedBufferParsesCleanly) {
	std::uint8_t raw[18] = {};
	const std::uint8_t msg[] = { 0xFFu, 0xFFu, 0x07u, 0x00u, 0x34u, 0x12u, 0x05u, 0x03u, 0x50u,
		                         0x04u, 0x00u, 0x02u, 0x01u, 0x00u, 0x00u, 0x80u, 0x3Fu };
	std::memcpy(raw + 1, msg, sizeof(msg));

	MessageView view{};
	ASSERT_EQ(MessageView::parse(as_span(raw + 1, sizeof(msg)), view), Status::Ok);
	EXPECT_EQ(view.header.sender, NodeId(0x0007u));
	EXPECT_EQ(view.header.sequence, SequenceNumber(0x1234u));
}

TEST(Message, BuilderSmallBufferFails) {
	std::uint8_t buf[CommonHeader::kSize - 1u] = {};
	MessageBuilder builder(Span<std::uint8_t>(buf, sizeof(buf)));
	EXPECT_EQ(builder.write_header(CommonHeader{}), Status::BufferFull);
	EXPECT_FALSE(builder.ok());
	EXPECT_TRUE(builder.written().empty());
}
