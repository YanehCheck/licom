#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <random>

#include <gtest/gtest.h>

#include "licom/simpleargs/reader.hpp"
#include "licom/simpleargs/writer.hpp"

using namespace licom;
using namespace licom::simpleargs;
using namespace licom::helpers;

namespace {

	template <typename T> void expect_bits_equal(T a, T b) {
		EXPECT_EQ(std::memcmp(&a, &b, sizeof(T)), 0);
	}

} // namespace

TEST(SimpleArgsRoundtrip, ScalarRoundtripAndValidateAgreement) {
	std::mt19937 rng(12345u);
	for (int i = 0; i < 128; ++i) {
		std::array<std::uint8_t, 256> buffer{};
		wire::Writer raw(buffer.data(), buffer.size());
		ArgsWriter writer(raw);

		const std::uint32_t u = rng();
		const std::int64_t s =
			static_cast<std::int64_t>((static_cast<std::uint64_t>(rng()) << 32) | rng());
		const float f = static_cast<float>(rng()) / 17.0f;
		const double d = static_cast<double>(rng()) / 19.0;
		writer.put<std::uint32_t>(u);
		writer.put<std::int64_t>(s);
		writer.put<float>(f);
		writer.put<double>(d);
		ASSERT_TRUE(writer.ok());

		const Span<const std::uint8_t> payload(buffer.data(), raw.size());
		std::size_t count = 0;
		ASSERT_EQ(ArgsReader::validate(payload, &count), Status::Ok);
		EXPECT_EQ(count, 4u);

		ArgsReader reader(payload);
		std::uint32_t u2 = 0;
		std::int64_t s2 = 0;
		float f2 = 0;
		double d2 = 0;
		ASSERT_EQ(reader.read(u2), Status::Ok);
		ASSERT_EQ(reader.read(s2), Status::Ok);
		ASSERT_EQ(reader.read(f2), Status::Ok);
		ASSERT_EQ(reader.read(d2), Status::Ok);
		EXPECT_EQ(u2, u);
		EXPECT_EQ(s2, s);
		expect_bits_equal(f2, f);
		expect_bits_equal(d2, d);
	}
}

TEST(SimpleArgsRoundtrip, ValidateMatchesNextLoop) {
	const std::uint8_t payload[] = { 0x02, 0x10, 0x01, 0x01, 0x0D, 0x01, 0x00, 'x' };
	const Span<const std::uint8_t> bytes(payload, sizeof(payload));
	ASSERT_EQ(ArgsReader::validate(bytes), Status::Ok);

	ArgsReader reader(bytes);
	Value v;
	std::size_t values = 0;
	while (!reader.at_end()) {
		ASSERT_EQ(reader.next(v), Status::Ok);
		++values;
	}
	EXPECT_EQ(values, 3u);
}

#endif // LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||
       // LICOM_ENABLE_OTA
