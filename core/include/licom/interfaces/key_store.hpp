#pragma once

#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

#if LICOM_ENABLE_KEY_PERMISSIONS
#include "licom/security/permissions.hpp"
#endif

namespace licom::interfaces {

	/**
	 * @brief Peer identity/profile context used for key scoping and selection.
	 */
	struct KeyPeerContext {
		types::NodeId peer_id = types::NodeId::solicitation();
		types::HardwareId hw_id{}; // empty = unknown/unspecified
		std::uint8_t tag = 0u;     // 0x00 = generic/unassigned
	};

	/**
	 * @brief Scoped usage and suite constraints for a pre-shared key.
	 */
	struct KeyMetadata {
		/** @brief Bitmask of allowed SecuritySuite IDs (bit N = suite N). 0xFFFF = any suite. */
		std::uint16_t allowed_suites = 0xFFFFu;

		/**
		 * @brief Optional NodeId scope.
		 * @details 0xFFFF (NodeId::solicitation()) allows any NodeId.
		 */
		types::NodeId peer_id = types::NodeId::solicitation();

		/**
		 * @brief Optional HardwareId scope.
		 * @details Empty HardwareId allows any device.
		 */
		types::HardwareId hw_id{};

		/**
		 * @brief Optional application tag scope (from Capabilities::tag).
		 * @details 0x00 allows any tag.
		 */
		std::uint8_t tag = 0u;

#if LICOM_ENABLE_KEY_PERMISSIONS
		/** @brief Permission bitmask granted to holders of this key. Defaults to all. */
		security::KeyPermissions permissions = security::perms::All;
#endif

		/** @brief True if this key may be used to protect outgoing messages. */
		bool allow_tx = true;

		/** @brief True if this key may be used to verify incoming messages. */
		bool allow_rx = true;

		/** @brief Specificity score for TX key selection (higher = more specific). */
		[[nodiscard]] constexpr std::uint8_t specificity() const noexcept {
			if (!hw_id.empty()) {
				return 3u;
			}
			if (peer_id != types::NodeId::solicitation()) {
				return 2u;
			}
			if (tag != 0u) {
				return 1u;
			}
			return 0u;
		}

		/** @brief Returns true if this key is authorized for @p peer, @p suite, and direction. */
		[[nodiscard]] constexpr bool allows(const KeyPeerContext& peer, types::SecuritySuite suite,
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
			if (!hw_id.empty() && hw_id != peer.hw_id) {
				return false;
			}
			if (peer_id != types::NodeId::solicitation() && peer_id != peer.peer_id) {
				return false;
			}
			if (tag != 0u && tag != peer.tag) {
				return false;
			}
			return true;
		}

		/** @brief Convenience overload when only NodeId is known. */
		[[nodiscard]] constexpr bool allows(types::NodeId peer, types::SecuritySuite suite,
		                                    bool for_tx) const noexcept {
			return allows(KeyPeerContext{ peer, {}, 0u }, suite, for_tx);
		}

#if LICOM_ENABLE_KEY_PERMISSIONS
		/** @brief Returns true if this key holds every permission in @p required. */
		[[nodiscard]] constexpr bool
		has_permission(security::KeyPermissions required) const noexcept {
			return permissions.satisfies(required);
		}
#endif
	};

	/**
	 * @brief Pre-shared key (PSK) lookup and scoping interface.
	 * @details Implemented by the application or security::StaticKeyStore.
	 */
	class IKeyStore {
	public:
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
		[[nodiscard]] virtual Status select_tx_key(types::NodeId dest, types::SecuritySuite suite,
		                                           std::uint8_t& out_key_id) const = 0;

		/**
		 * @brief Context-aware TX key selection (supports hw_id and tag scoping).
		 * @details Defaults to delegating to select_tx_key(peer.peer_id, suite, out_key_id).
		 */
		[[nodiscard]] virtual Status select_tx_key(const KeyPeerContext& peer,
		                                           types::SecuritySuite suite,
		                                           std::uint8_t& out_key_id) const {
			return select_tx_key(peer.peer_id, suite, out_key_id);
		}
	};

} // namespace licom::interfaces
