#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "licom/simpleargs/reader.hpp"

using namespace licom;
using namespace licom::simpleargs;

namespace {

	using Bytes = std::vector<std::uint8_t>;

	Span<const std::uint8_t> span_of(const Bytes& b) {
		return Span<const std::uint8_t>(b.data(), b.size());
	}

	bool is_structural(Status s) {
		return s == Status::Truncated || s == Status::BadLength || s == Status::BadTag ||
		       s == Status::BadBool;
	}

	Bytes golden_stream() {
		return { 0x00, 0x01, 0x01, 0x05, 0xFE, 0xFF, 0x0E, 0x02, 0x00, 0xAA, 0xBB,
			     0x0F, 0x04, 0x03, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00 };
	}

} // namespace

TEST(SimpleArgsReader, ReadsScalarsAndArray) {
	const std::uint8_t payload[] = { 0x01, 0x01, 0x05, 0x34, 0x12, 0x0D, 0x02, 0x00, 'o',  'k',
		                             0x0F, 0x04, 0x03, 0x00, 0x01, 0x00, 0xFF, 0xFF, 0x34, 0x12 };

	ArgsReader reader(Span<const std::uint8_t>(payload, sizeof(payload)));

	bool b = false;
	ASSERT_EQ(reader.read(b), Status::Ok);
	EXPECT_TRUE(b);

	std::int16_t i16 = 0;
	ASSERT_EQ(reader.read(i16), Status::Ok);
	EXPECT_EQ(i16, 0x1234);

	std::string_view s;
	ASSERT_EQ(reader.read_str(s), Status::Ok);
	EXPECT_EQ(s, "ok");

	ArrayView view;
	ASSERT_EQ(reader.read_array(view), Status::Ok);
	ASSERT_EQ(view.element_type(), Type::Tag::U16);
	ASSERT_EQ(view.size(), 3u);
	std::uint16_t out = 0;
	ASSERT_EQ(view.get(2, out), Status::Ok);
	EXPECT_EQ(out, 0x1234u);
	EXPECT_TRUE(reader.at_end());
}

TEST(SimpleArgsReader, TypeMismatchDoesNotAdvance) {
	const std::uint8_t payload[] = { 0x02, 0xAA };
	ArgsReader reader(Span<const std::uint8_t>(payload, sizeof(payload)));

	std::uint16_t u16 = 0;
	EXPECT_EQ(reader.read(u16), Status::TypeMismatch);
	EXPECT_EQ(reader.remaining(), sizeof(payload));

	std::uint8_t u8 = 0;
	EXPECT_EQ(reader.read(u8), Status::Ok);
	EXPECT_EQ(u8, 0xAAu);
}

TEST(SimpleArgsReader, BadInputs) {
	{
		const std::uint8_t payload[] = { 0x10 };
		EXPECT_EQ(ArgsReader::validate(Span<const std::uint8_t>(payload, sizeof(payload))),
		          Status::BadTag);
	}
	{
		const std::uint8_t payload[] = { 0x01, 0x02 };
		EXPECT_EQ(ArgsReader::validate(Span<const std::uint8_t>(payload, sizeof(payload))),
		          Status::BadBool);
	}
	{
		const std::uint8_t payload[] = { 0x0F, 0x00, 0x00, 0x00 };
		EXPECT_EQ(ArgsReader::validate(Span<const std::uint8_t>(payload, sizeof(payload))),
		          Status::BadTag);
	}
	{
		const std::uint8_t payload[] = { 0x0E, 0x04, 0x00, 1, 2 };
		EXPECT_EQ(ArgsReader::validate(Span<const std::uint8_t>(payload, sizeof(payload))),
		          Status::BadLength);
	}
}

TEST(SimpleArgsReader, UnalignedPayload) {
	const std::uint8_t payload[] = { 0xFF, 0x06, 0x78, 0x56, 0x34, 0x12 };
	ArgsReader reader(Span<const std::uint8_t>(payload + 1, sizeof(payload) - 1));
	std::uint32_t v = 0;
	ASSERT_EQ(reader.read(v), Status::Ok);
	EXPECT_EQ(v, 0x12345678u);
}

TEST(SimpleArgsReader, Utf8ValidationIsOptionalHelper) {
	EXPECT_TRUE(is_valid_utf8("hello"));
	const char bad[] = { static_cast<char>(0xC0), static_cast<char>(0xAF), 0 };
	EXPECT_FALSE(is_valid_utf8(std::string_view(bad, 2)));
}

TEST(SimpleArgsReader, EveryPrefixIsValidOnlyAtValueBoundaries) {
	const Bytes full = golden_stream();
	const std::set<std::size_t> boundaries = { 0, 1, 3, 6, 11, 21 };

	for (std::size_t cut = 0; cut <= full.size(); ++cut) {
		const Bytes prefix(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(cut));
		const Status s = ArgsReader::validate(span_of(prefix));
		if (boundaries.count(cut)) {
			EXPECT_EQ(s, Status::Ok) << "cut=" << cut;
		}
		else {
			EXPECT_TRUE(is_structural(s)) << "cut=" << cut;
		}
	}
}

TEST(SimpleArgsReader, RejectsMalformedStreams) {
	struct Case {
		const char* name;
		Bytes bytes;
		Status expected;
	};
	const Case cases[] = {
		{ "reserved tag 0x10", { 0x10 }, Status::BadTag },
		{ "reserved tag 0xFF", { 0xFF }, Status::BadTag },
		{ "bool 0x02", { 0x01, 0x02 }, Status::BadBool },
		{ "bool array with 0x02", { 0x0F, 0x01, 0x02, 0x00, 0x01, 0x02 }, Status::BadBool },
		{ "elem_tag VOID", { 0x0F, 0x00, 0x00, 0x00 }, Status::BadTag },
		{ "elem_tag STR", { 0x0F, 0x0D, 0x00, 0x00 }, Status::BadTag },
		{ "elem_tag BYTES", { 0x0F, 0x0E, 0x00, 0x00 }, Status::BadTag },
		{ "elem_tag ARRAY (nested)", { 0x0F, 0x0F, 0x00, 0x00 }, Status::BadTag },
		{ "elem_tag reserved", { 0x0F, 0x10, 0x00, 0x00 }, Status::BadTag },
		{ "STR longer than data", { 0x0D, 0x05, 0x00, 'a', 'b' }, Status::BadLength },
		{ "BYTES 0xFFFF, no data", { 0x0E, 0xFF, 0xFF }, Status::BadLength },
		{ "U64 array count overruns", { 0x0F, 0x08, 0xFF, 0xFF, 0x00 }, Status::BadLength },
		{ "missing value bytes", { 0x06, 0x01, 0x02 }, Status::Truncated },
		{ "tag only", { 0x04 }, Status::Truncated },
	};
	for (const Case& c : cases) {
		const Status s = ArgsReader::validate(span_of(c.bytes));
		EXPECT_TRUE(is_structural(s)) << c.name;
	}
}

TEST(SimpleArgsReader, SignExtensionAndWidening) {
	const Bytes b = { 0x03, 0xFF, 0x02, 0xFF, 0x05, 0x00, 0x80 };
	ArgsReader r(span_of(b));
	Value v;
	ASSERT_EQ(r.next(v), Status::Ok);
	EXPECT_EQ(v.as_i64(), -1);
	ASSERT_EQ(r.next(v), Status::Ok);
	EXPECT_EQ(v.as_u64(), 255u);
	ASSERT_EQ(r.next(v), Status::Ok);
	EXPECT_EQ(v.as_i64(), -32768);
}

TEST(SimpleArgsReader, EmptyValuesAreValid) {
	const Bytes b = { 0x0D, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x0F, 0x02, 0x00, 0x00, 0x00, 0x00 };
	EXPECT_EQ(ArgsReader::validate(span_of(b)), Status::Ok);
}

TEST(SimpleArgsReader, StringAcceptsNulAndInvalidUtf8) {
	const Bytes b = { 0x0D, 0x03, 0x00, 'a', 0x00, 0xFF };
	ArgsReader r(span_of(b));
	std::string_view s;
	ASSERT_EQ(r.read_str(s), Status::Ok);
	EXPECT_EQ(s.size(), 3u);
}

TEST(SimpleArgsReader, ViewBoundsAndTypes) {
	const Bytes b = { 0x0F, 0x04, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00 };
	ArgsReader r(span_of(b));
	ArrayView a;
	ASSERT_EQ(r.read_array(a), Status::Ok);

	std::uint16_t v = 0;
	EXPECT_EQ(a.get<std::uint16_t>(1, v), Status::Ok);
	EXPECT_EQ(a.get<std::uint16_t>(2, v), Status::BadValue);
	std::uint8_t wrong = 0;
	EXPECT_EQ(a.get<std::uint8_t>(0, wrong), Status::TypeMismatch);

	std::array<std::uint16_t, 2> out{};
	EXPECT_EQ(a.copy_to(Span<std::uint16_t>(out.data(), out.size())), Status::Ok);
	EXPECT_EQ(out[1], 2);
	std::array<std::uint16_t, 1> small{};
	EXPECT_EQ(a.copy_to(Span<std::uint16_t>(small.data(), small.size())), Status::BufferFull);
}

TEST(SimpleArgsReader, UnalignedElementsDecodeCorrectly) {
	std::array<std::uint8_t, 32> storage{};
	const Bytes payload = {
		0x0F, 0x06, 0x02, 0x00, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xBE, 0xAD, 0xDE
	};
	std::memcpy(storage.data() + 1, payload.data(), payload.size());

	ArgsReader r(Span<const std::uint8_t>(storage.data() + 1, payload.size()));
	ArrayView a;
	ASSERT_EQ(r.read_array(a), Status::Ok);
	std::uint32_t v = 0;
	ASSERT_EQ(a.get<std::uint32_t>(0, v), Status::Ok);
	EXPECT_EQ(v, 0x12345678u);
	ASSERT_EQ(a.get<std::uint32_t>(1, v), Status::Ok);
	EXPECT_EQ(v, 0xDEADBEEFu);
}
