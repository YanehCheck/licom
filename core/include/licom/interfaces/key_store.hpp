#pragma once

#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

namespace licom::interfaces {

	/**
	 * @brief Scoped usage and suite constraints for a pre-shared key.
	 */
	struct KeyMetadata {
		/** @brief Bitmask of allowed SecuritySuite IDs (bit N = suite N). 0xFFFF = any suite. */
		std::uint16_t allowed_suites = 0xFFFFu;

		/**
		 * @brief Peer scope for this key.
		 * @details If unicast, restricts use to communication with that specific peer.
		 *          0xFFFF (NodeId::solicitation()) allows any peer (shared key).
		 */
		types::NodeId peer_id = types::NodeId::solicitation();

		/** @brief True if this key may be used to protect outgoing messages. */
		bool allow_tx = true;

		/** @brief True if this key may be used to verify incoming messages. */
		bool allow_rx = true;

		/** @brief Returns true if this key is authorized for @p peer, @p suite, and direction. */
		[[nodiscard]] constexpr bool allows(types::NodeId peer, types::SecuritySuite suite,
		                                    bool for_tx) const noexcept {
			if (for_tx ? !allow_tx : !allow_rx) {
				return false;
			}
			if (suite.is_reserved()) {
				return false;
			}
			const auto suite_bit = static_cast<std::uint16_t>(1u << suite.raw());
			if ((allowed_suites & suite_bit) == 0u) {
				return false;
			}
			if (peer_id != types::NodeId::solicitation() && peer_id != peer) {
				return false;
			}
			return true;
		}
	};

	/**
	 * @brief Pre-shared key (PSK) lookup and scoping interface.
	 * @details Implemented by the application or core::StaticKeyStore.
	 */
	class IKeyStore {
	public:
		/** @brief Maximum supported PSK length in bytes 256-bit for ChaCha20-Poly1305). */
		inline static constexpr std::size_t kMaxKeyBytes = 32u;

		virtual ~IKeyStore() = default;

		/**
		 * @brief Looks up the PSK identified by @p key_id.
		 * @param key_id Wire key identifier from the SECURITY section.
		 * @param key_out Caller-owned buffer to receive the key bytes.
		 * @param out_len Set to the key length in bytes on Status::Ok.
		 * @param out_meta Optional pointer to receive key scope/permissions metadata.
		 * @return Status::Ok on success, Status::NotFound if @p key_id is unknown, or
		 *         Status::BufferFull if @p key_out is smaller than the stored key.
		 */
		[[nodiscard]] virtual Status find_key(std::uint8_t key_id,
		                                      helpers::Span<std::uint8_t> key_out,
		                                      std::size_t& out_len,
		                                      KeyMetadata* out_meta = nullptr) const = 0;

		/**
		 * @brief Selects an authorized TX key_id for sending to @p dest with @p suite.
		 * @param dest Destination NodeId (unicast peer or 0xFFFF for broadcast/multicast).
		 * @param suite Security suite to be used.
		 * @param out_key_id Selected key identifier on Status::Ok.
		 * @return Status::Ok if a matching TX key exists, Status::NotFound otherwise.
		 */
		[[nodiscard]] virtual Status select_tx_key(types::NodeId dest,
		                                           types::SecuritySuite suite,
		                                           std::uint8_t& out_key_id) const = 0;
	};

} // namespace licom::interfaces

