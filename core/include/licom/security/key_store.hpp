#pragma once

#if LICOM_ENABLE_SECURITY

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/interfaces/key_store.hpp"
#include "licom/status.hpp"
#include "licom/config.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

namespace licom::security {

	/**
	 * @brief Compile-time pre-shared key table entry.
	 */
	struct KeyEntry {
		std::uint8_t key_id = 0u;
		std::uint8_t key_len = 0u;
		std::array<std::uint8_t, config::kMaxSecurityKeyLength> key{};
		interfaces::KeyMetadata meta{};
	};

	/**
	 * @brief Helper to construct a KeyEntry from any std::array<uint8_t, N> (1 <= N <= kMaxSecurityKeyLength).
	 */
	template <std::size_t N>
	[[nodiscard]] constexpr KeyEntry make_key_entry(std::uint8_t key_id,
	                                                const std::array<std::uint8_t, N>& key,
	                                                const interfaces::KeyMetadata& meta = {}) {
		static_assert(N > 0u && N <= kMaxSecurityKeyLength,
		              "Key length must be 1..kMaxSecurityKeyLength");
		KeyEntry e{};
		e.key_id = key_id;
		e.key_len = static_cast<std::uint8_t>(N);
		for (std::size_t i = 0u; i < N; ++i) {
			e.key[i] = key[i];
		}
		e.meta = meta;
		return e;
	}

	/**
	 * @brief Fixed-capacity, allocation-free IKeyStore for pre-shared keys.
	 * @details Supports both a compile-time ROM table bound via set_keys() and runtime
	 *          entries added via add_key(). Prefers peer-scoped keys over shared keys.
	 */
	class StaticKeyStore final : public interfaces::IKeyStore {
	public:
		inline static constexpr std::size_t kCapacity = config::kMaxSecurityKeys;

		StaticKeyStore() = default;

		/** @brief Binds a compile-time key table (zero RAM copy; lives in ROM/flash). */
		void set_keys(helpers::Span<const KeyEntry> table) {
			static_keys_ = table;
		}

		[[nodiscard]] Status add_key(std::uint8_t key_id, helpers::Span<const std::uint8_t> key,
		                             const interfaces::KeyMetadata& meta = {});

		[[nodiscard]] Status remove_key(std::uint8_t key_id);

		void clear();

		[[nodiscard]] std::size_t count() const;

		[[nodiscard]] Status find_key(std::uint8_t key_id, helpers::Span<std::uint8_t> key_out,
		                              std::size_t& out_len,
		                              interfaces::KeyMetadata* out_meta = nullptr) const override;

		[[nodiscard]] Status select_tx_key(types::NodeId dest, types::SecuritySuite suite,
		                                   std::uint8_t& out_key_id) const override;

	private:
		struct Entry {
			bool occupied = false;
			std::uint8_t key_id = 0u;
			std::uint8_t key_len = 0u;
			std::array<std::uint8_t, config::kMaxSecurityKeyLength> key{};
			interfaces::KeyMetadata meta{};
		};

		helpers::Span<const KeyEntry> static_keys_{};
		std::array<Entry, kCapacity> entries_{};
	};

} // namespace licom::security

/**
 * @brief Declares a shared (broadcast/unicast) KeyEntry.
 * @param id_val   Numeric key_id (u8).
 * @param key_arr  std::array<std::uint8_t, N> containing the key bytes.
 * @param ...      Optional KeyMetadata override.
 */
#define DEFINE_KEY(id_val, key_arr, ...)                                                           \
	(void) licom_ks_ref_.add_key(                                                                  \
		(id_val), ::licom::helpers::Span<const std::uint8_t>((key_arr).data(), (key_arr).size()),  \
		##__VA_ARGS__);

/**
 * @brief Declares a peer-scoped KeyEntry (peer_id = @p peer_val).
 * @param id_val   Numeric key_id (u8).
 * @param peer_val Target NodeId raw value (u16).
 * @param key_arr  std::array<std::uint8_t, N> containing the key bytes.
 */
#define DEFINE_PEER_KEY(id_val, peer_val, key_arr)                                                 \
	(void) licom_ks_ref_.add_key(                                                                  \
		(id_val), ::licom::helpers::Span<const std::uint8_t>((key_arr).data(), (key_arr).size()),  \
		[]() {                                                                                     \
			::licom::interfaces::KeyMetadata m{};                                                  \
			m.peer_id = ::licom::types::NodeId(peer_val);                                          \
			return m;                                                                              \
		}());

/**
 * @brief Defines a table and binds it to @p store.
 * @param store Target licom::security::StaticKeyStore instance.
 * @param ...   One or more DEFINE_KEY(...) / DEFINE_PEER_KEY(...) items.
 */
#define LICOM_DEFINE_KEYS(store, ...)                                                              \
	do {                                                                                           \
		auto& licom_ks_ref_ = (store);                                                             \
		__VA_ARGS__                                                                                \
	} while (0)

#endif // LICOM_ENABLE_SECURITY
