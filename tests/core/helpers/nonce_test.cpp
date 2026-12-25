#include <array>
#include <cstdint>

#include <gtest/gtest.h>

#include "licom/config.hpp"
#if LICOM_ENABLE_SECURITY
#include "licom/helpers/nonce.hpp"
#endif

namespace {

#if LICOM_ENABLE_SECURITY
	using licom::Status;
	using licom::helpers::build_nonce96;
	using licom::helpers::kNonceSize;
	using licom::helpers::Span;
	using licom::helpers::write_nonce96;
	using licom::types::CryptoSequence;
	using licom::types::NodeId;
	using licom::types::RestartEpoch;

	TEST(Nonce96, ExactWireLayoutLittleEndian) {
		const auto nonce = build_nonce96(NodeId(0x1234u), NodeId(0xABCDu), RestartEpoch(0x5Au),
		                                 CryptoSequence(0x78563412u));
		const std::array<std::uint8_t, kNonceSize> expected{
			0x34u, 0x12u,              // send (LE)
			0xCDu, 0xABu,              // dest (LE)
			0x5Au,                     // epoch
			0x00u, 0x00u, 0x00u,       // 3 zero bytes
			0x12u, 0x34u, 0x56u, 0x78u // crypto_seq (LE)
		};
		EXPECT_EQ(nonce, expected);
	}

	TEST(Nonce96, WriteFailsWhenBufferTooSmall) {
		std::array<std::uint8_t, 11u> small{};
		EXPECT_EQ(write_nonce96(Span<std::uint8_t>(small.data(), small.size()), NodeId(1u),
		                        NodeId(2u), RestartEpoch(3u), CryptoSequence(4u)),
		          Status::BufferFull);
	}
#endif

} // namespace

