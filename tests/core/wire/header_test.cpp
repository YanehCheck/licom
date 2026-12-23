#include "licom/wire/header.hpp"
#include "licom/types/reason.hpp"
#include <cstring>
#include <gtest/gtest.h>

using namespace licom;
using namespace licom::types;
using namespace licom::wire;

namespace {

	bool headers_equal(const CommonHeader& lhs, const CommonHeader& rhs) {
		return lhs.destination == rhs.destination && lhs.sender == rhs.sender &&
		       lhs.sequence == rhs.sequence && lhs.epoch == rhs.epoch &&
		       lhs.ack_requested == rhs.ack_requested && lhs.priority == rhs.priority;
	}

} // namespace

TEST(CommonHeader, SimpleExample) {
	const std::uint8_t bytes[] = { 0xFF, 0xFF, 0x07, 0x00, 0x34, 0x12, 0x05, 0x03 };

	Reader reader(bytes, sizeof bytes);
	CommonHeader header;
	ASSERT_EQ(CommonHeader::decode(reader, header), Status::Ok);
	EXPECT_EQ(header.destination.raw(), 0xFFFF);
	EXPECT_EQ(header.sender.raw(), 0x0007);
	EXPECT_EQ(header.sequence.raw(), 0x1234);
	EXPECT_EQ(header.epoch.raw(), 5);
	EXPECT_FALSE(header.ack_requested);
	EXPECT_EQ(header.priority, Priority::normal());

	std::uint8_t encoded[CommonHeader::kSize] = {};
	Writer writer(encoded, sizeof encoded);
	ASSERT_EQ(header.encode(writer), Status::Ok);
	EXPECT_EQ(std::memcmp(encoded, bytes, sizeof bytes), 0);
}

TEST(CommonHeader, Truncated) {
	const std::uint8_t bytes[7] = {};
	Reader reader(bytes, sizeof bytes);
	CommonHeader header;
	EXPECT_EQ(CommonHeader::decode(reader, header), Status::Truncated);
}

TEST(CommonHeader, EncodeIntoSmallBufferFails) {
	std::uint8_t buffer[7] = {};
	Writer writer(buffer, sizeof buffer);
	EXPECT_EQ(CommonHeader{}.encode(writer), Status::BufferFull);
}

TEST(CommonHeader, AllPrioritiesAndAckBitRoundTrip) {
	for (int p = 0; p <= 7; ++p) {
		for (bool ack : { false, true }) {
			CommonHeader in;
			in.priority = Priority::from_bits(static_cast<std::uint8_t>(p));
			in.ack_requested = ack;

			std::uint8_t buffer[CommonHeader::kSize] = {};
			Writer writer(buffer, sizeof buffer);
			ASSERT_EQ(in.encode(writer), Status::Ok);

			Reader reader(buffer, sizeof buffer);
			CommonHeader out;
			ASSERT_EQ(CommonHeader::decode(reader, out), Status::Ok);
			EXPECT_TRUE(headers_equal(in, out));
		}
	}
}
