#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>

#include "licom/helpers/endian.hpp"

using namespace licom::helpers;

TEST(Endian, ByteSwap16) {
	EXPECT_EQ(byte_swap(static_cast<std::uint16_t>(0x0000u)), 0x0000u);
	EXPECT_EQ(byte_swap(static_cast<std::uint16_t>(0xFFFFu)), 0xFFFFu);
	EXPECT_EQ(byte_swap(static_cast<std::uint16_t>(0x1234u)), 0x3412u);
	EXPECT_EQ(byte_swap(static_cast<std::uint16_t>(0x00FFu)), 0xFF00u);
	EXPECT_EQ(byte_swap(byte_swap(static_cast<std::uint16_t>(0xABCDu))), 0xABCDu);
}

TEST(Endian, ByteSwap32) {
	EXPECT_EQ(byte_swap(static_cast<std::uint32_t>(0x00000000u)), 0x00000000u);
	EXPECT_EQ(byte_swap(static_cast<std::uint32_t>(0xFFFFFFFFu)), 0xFFFFFFFFu);
	EXPECT_EQ(byte_swap(static_cast<std::uint32_t>(0x12345678u)), 0x78563412u);
	EXPECT_EQ(byte_swap(static_cast<std::uint32_t>(0x01020304u)), 0x04030201u);
	EXPECT_EQ(byte_swap(byte_swap(static_cast<std::uint32_t>(0x89ABCDEFu))), 0x89ABCDEFu);
}

TEST(Endian, ByteSwap64) {
	EXPECT_EQ(byte_swap(0x0000000000000000ULL), 0x0000000000000000ULL);
	EXPECT_EQ(byte_swap(0xFFFFFFFFFFFFFFFFULL), 0xFFFFFFFFFFFFFFFFULL);
	EXPECT_EQ(byte_swap(0x0102030405060708ULL), 0x0807060504030201ULL);
	EXPECT_EQ(byte_swap(0x1122334455667788ULL), 0x8877665544332211ULL);
	EXPECT_EQ(byte_swap(byte_swap(0xFEDCBA9876543210ULL)), 0xFEDCBA9876543210ULL);
}

TEST(Endian, LoadAndStoreLe16) {
	constexpr std::uint16_t val = 0xBEEFu;
	constexpr std::array<std::uint8_t, 2> le_bytes = { 0xEFu, 0xBEu };
	constexpr std::array<std::uint8_t, 2> be_bytes = { 0xBEu, 0xEFu };

	EXPECT_EQ(load_le16(le_bytes.data()), val);
	EXPECT_EQ(load_le16(be_bytes.data()), byte_swap(val));

	std::array<std::uint8_t, 2> out{};
	store_le16(out.data(), val);
	EXPECT_EQ(out, le_bytes);
}

TEST(Endian, LoadAndStoreLe32) {
	constexpr std::uint32_t val = 0x12345678u;
	constexpr std::array<std::uint8_t, 4> le_bytes = { 0x78u, 0x56u, 0x34u, 0x12u };
	constexpr std::array<std::uint8_t, 4> be_bytes = { 0x12u, 0x34u, 0x56u, 0x78u };

	EXPECT_EQ(load_le32(le_bytes.data()), val);
	EXPECT_EQ(load_le32(be_bytes.data()), byte_swap(val));

	std::array<std::uint8_t, 4> out{};
	store_le32(out.data(), val);
	EXPECT_EQ(out, le_bytes);
}

TEST(Endian, LoadAndStoreLe64) {
	constexpr std::uint64_t val = 0x0102030405060708ULL;
	constexpr std::array<std::uint8_t, 8> le_bytes = { 0x08u, 0x07u, 0x06u, 0x05u,
		                                               0x04u, 0x03u, 0x02u, 0x01u };
	constexpr std::array<std::uint8_t, 8> be_bytes = { 0x01u, 0x02u, 0x03u, 0x04u,
		                                               0x05u, 0x06u, 0x07u, 0x08u };

	EXPECT_EQ(load_le64(le_bytes.data()), val);
	EXPECT_EQ(load_le64(be_bytes.data()), byte_swap(val));

	std::array<std::uint8_t, 8> out{};
	store_le64(out.data(), val);
	EXPECT_EQ(out, le_bytes);
}

static_assert(byte_swap(static_cast<std::uint16_t>(0x1234u)) == 0x3412u);
static_assert(byte_swap(static_cast<std::uint32_t>(0x12345678u)) == 0x78563412u);
static_assert(byte_swap(0x0102030405060708ULL) == 0x0807060504030201ULL);

TEST(Endian, LittleAndBigEndianWireByteOrder) {
	constexpr std::uint32_t value = 0x12345678u;

	// Little-endian wire bytes (LSB first)
	constexpr std::array<std::uint8_t, 4> le_bytes = { 0x78u, 0x56u, 0x34u, 0x12u };
	// Big-endian wire bytes (MSB first)
	constexpr std::array<std::uint8_t, 4> be_bytes = { 0x12u, 0x34u, 0x56u, 0x78u };

	EXPECT_EQ(load_le32(le_bytes.data()), value);
	EXPECT_EQ(load_le32(be_bytes.data()), byte_swap(value));
	EXPECT_NE(load_le32(be_bytes.data()), value);

	std::array<std::uint8_t, 4> out{};
	store_le32(out.data(), value);
	EXPECT_EQ(out, le_bytes);
	EXPECT_NE(out, be_bytes);
}

namespace {
	// Simulated BE host implementation copy.

	template <bool HostIsLE>
	std::uint32_t load_le32_sim(const std::uint8_t* p) {
		std::uint32_t v = 0;
		std::memcpy(&v, p, sizeof v);
		if constexpr (!HostIsLE) {
			v = byte_swap(v);
		}
		return v;
	}

	template <bool HostIsLE>
	void store_le32_sim(std::uint8_t* p, std::uint32_t v) {
		if constexpr (!HostIsLE) {
			v = byte_swap(v);
		}
		std::memcpy(p, &v, sizeof v);
	}

} // namespace

TEST(Endian, SimulatedHostLittleAndBigEndian) {
	constexpr std::uint32_t value = 0x01020304u;
	constexpr std::array<std::uint8_t, 4> wire_le = { 0x04u, 0x03u, 0x02u, 0x01u };

	EXPECT_EQ(load_le32_sim<true>(wire_le.data()), value);

	EXPECT_EQ(load_le32_sim<false>(wire_le.data()), byte_swap(value));

	std::array<std::uint8_t, 4> buf{};
	store_le32_sim<false>(buf.data(), byte_swap(value));
	EXPECT_EQ(buf, wire_le);
}
