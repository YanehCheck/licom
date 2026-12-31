#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include <gtest/gtest.h>

#include "licom/simpleargs/writer.hpp"

using namespace licom;
using namespace licom::simpleargs;

using namespace licom::helpers;

namespace {

	template <typename WriteFn> std::size_t written_size(WriteFn fn) {
		std::array<std::uint8_t, 128> buffer{};
		wire::Writer raw(buffer.data(), buffer.size());
		ArgsWriter writer(raw);
		fn(writer);
		EXPECT_TRUE(writer.ok());
		return raw.size();
	}

} // namespace

TEST(SimpleArgsWriter, GoldenBytes) {
	std::array<std::uint8_t, 64> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter writer(raw);

	writer.put_void();
	writer.put<bool>(true);
	writer.put<std::int16_t>(-2);
	const std::uint8_t bytes[] = { 0xAA, 0xBB };
	writer.put_bytes(Span<const std::uint8_t>(bytes, sizeof(bytes)));
	const std::uint16_t arr[] = { 1, 2, 3 };
	writer.put_array(Span<const std::uint16_t>(arr, 3));

	ASSERT_TRUE(writer.ok());
	const std::uint8_t expected[] = { 0x00, 0x01, 0x01, 0x05, 0xFE, 0xFF, 0x0E,
		                              0x02, 0x00, 0xAA, 0xBB, 0x0F, 0x04, 0x03,
		                              0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00 };
	ASSERT_EQ(raw.size(), sizeof(expected));
	EXPECT_EQ(std::memcmp(buffer.data(), expected, sizeof(expected)), 0);
}

TEST(SimpleArgsWriter, TooFewStreamedElementsFails) {
	std::array<std::uint8_t, 32> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter writer(raw);

	writer.begin_array(Type::u16(), 2);
	writer.put_element<std::uint16_t>(1);
	writer.end_array();
	EXPECT_FALSE(writer.ok());
}

TEST(SimpleArgsWriter, WrongElementTypeFails) {
	std::array<std::uint8_t, 32> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter writer(raw);

	writer.begin_array(Type::u16(), 1);
	writer.put_element<std::uint8_t>(1);
	EXPECT_FALSE(writer.ok());
}

TEST(SimpleArgsWriter, OversizeStringFails) {
	std::array<std::uint8_t, Type::kMaxVarLength + 100> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter writer(raw);

	std::string large(Type::kMaxVarLength + 1, 'x');
	writer.put_str(large);
	EXPECT_FALSE(writer.ok());
}

TEST(SimpleArgsWriter, TooSmallBufferFails) {
	std::array<std::uint8_t, 100> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter writer(raw);

	std::string large(101, 'x');
	writer.put_str(large);
	EXPECT_FALSE(writer.ok());
}


TEST(SimpleArgsWriter, EncodedSizeHelpersMatchWrites) {
	EXPECT_EQ(written_size([](ArgsWriter& w) { w.put<std::uint32_t>(0x12345678u); }),
	          encoded_size(Type::u32()));
	EXPECT_EQ(written_size([](ArgsWriter& w) { w.put_str("hello"); }), encoded_size_str(5));
	const std::uint8_t b[7] = {};
	EXPECT_EQ(written_size([&](ArgsWriter& w) { w.put_bytes(Span<const std::uint8_t>(b, 7)); }),
	          encoded_size_bytes(7));
	const std::uint16_t a[3] = {};
	EXPECT_EQ(written_size([&](ArgsWriter& w) { w.put_array(Span<const std::uint16_t>(a, 3)); }),
	          encoded_size_array(Type::u16(), 3));
}

TEST(SimpleArgsWriter, StreamingArrayEqualsPutArray) {
	const std::uint16_t arr[] = { 7, 8, 9 };
	std::array<std::uint8_t, 32> a{}, b{};
	wire::Writer ra(a.data(), a.size()), rb(b.data(), b.size());
	ArgsWriter wa(ra), wb(rb);

	wa.put_array(Span<const std::uint16_t>(arr, 3));
	wb.begin_array(Type::u16(), 3);
	for (auto v : arr) {
		wb.put_element<std::uint16_t>(v);
	}
	wb.end_array();

	ASSERT_TRUE(wa.ok());
	ASSERT_TRUE(wb.ok());
	ASSERT_EQ(ra.size(), rb.size());
	EXPECT_EQ(std::memcmp(a.data(), b.data(), ra.size()), 0);
}

TEST(SimpleArgsWriter, TooManyStreamedElementsFails) {
	std::array<std::uint8_t, 32> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter w(raw);
	w.begin_array(Type::u8(), 1);
	w.put_element<std::uint8_t>(1);
	w.put_element<std::uint8_t>(2);
	EXPECT_FALSE(w.ok());
}

TEST(SimpleArgsWriter, FailureIsStickyAndWritesNothingMore) {
	std::array<std::uint8_t, 4> buffer{};
	wire::Writer raw(buffer.data(), buffer.size());
	ArgsWriter w(raw);
	w.put<std::uint32_t>(1);
	ASSERT_FALSE(w.ok());
	const std::size_t size_after_failure = raw.size();
	w.put<std::uint8_t>(1);
	EXPECT_EQ(raw.size(), size_after_failure);
	EXPECT_FALSE(w.ok());
}

TEST(SimpleArgsWriter, EveryTooSmallBufferFailsAndExactSizeSucceeds) {
	auto write_all = [](ArgsWriter& w) {
		w.put_void();
		w.put<bool>(true);
		w.put<std::int16_t>(-2);
		w.put_str("hi");
		const std::uint8_t d[] = { 1, 2 };
		w.put_bytes(Span<const std::uint8_t>(d, 2));
	};
	std::array<std::uint8_t, 64> big{};
	wire::Writer rb(big.data(), big.size());
	ArgsWriter wb(rb);
	write_all(wb);
	const std::size_t needed = rb.size();

	for (std::size_t n = 0; n <= needed; ++n) {
		std::array<std::uint8_t, 64> buf{};
		wire::Writer r(buf.data(), n);
		ArgsWriter w(r);
		write_all(w);
		EXPECT_EQ(w.ok(), n == needed) << "buffer=" << n;
	}
}

#endif // LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||
       // LICOM_ENABLE_OTA
