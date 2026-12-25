#include "licom/helpers/nonce.hpp"

#include "licom/helpers/endian.hpp"

#if LICOM_ENABLE_SECURITY

namespace licom::helpers {

	Status write_nonce96(Span<std::uint8_t> out, types::NodeId sender, types::NodeId dest,
	                     types::RestartEpoch epoch, types::CryptoSequence crypto_seq) noexcept {
		if (out.size() < kNonceSize) {
			return Status::BufferFull;
		}
		store_le16(out.data() + 0u, sender.raw());
		store_le16(out.data() + 2u, dest.raw());
		out[4u] = epoch.raw();
		out[5u] = 0u;
		out[6u] = 0u;
		out[7u] = 0u;
		store_le32(out.data() + 8u, crypto_seq.raw());
		return Status::Ok;
	}

	std::array<std::uint8_t, kNonceSize> build_nonce96(types::NodeId sender, types::NodeId dest,
	                                                   types::RestartEpoch epoch,
	                                                   types::CryptoSequence crypto_seq) noexcept {
		std::array<std::uint8_t, kNonceSize> nonce{};
		(void) write_nonce96(Span<std::uint8_t>(nonce.data(), nonce.size()), sender, dest, epoch,
		                     crypto_seq);
		return nonce;
	}

} // namespace licom::helpers

#endif // LICOM_ENABLE_SECURITY

