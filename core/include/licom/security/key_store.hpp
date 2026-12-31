#pragma once

#if LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/interfaces/key_store.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

#if LICOM_ENABLE_KEY_PERMISSIONS
#include "licom/security/permissions.hpp"
#endif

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
	 * @brief Helper to construct a KeyEntry from any std::array<uint8_t, N> (1 <= N <=
	 * kMaxSecurityKeyLength).
	 */
	template <std::size_t N>
	[[nodiscard]] constexpr KeyEntry make_key_entry(std::uint8_t key_id,
	                                                const std::array<std::uint8_t, N>& key,
	                                                const interfaces::KeyMetadata& meta = {}) {
		static_assert(N > 0u && N <= config::kMaxSecurityKeyLength,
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
	 *          entries added via add_key(). Selects the most specific matching key
	 *          (hw_id > peer_id > tag > shared).
	 */
	class StaticKeyStore final : public interfaces::IKeyStore {
	public:
		inline static constexpr std::size_t kDynamicCapacity = config::kMaxDynamicSecurityKeys;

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

		[[nodiscard]] Status select_tx_key(const interfaces::KeyPeerContext& peer,
		                                   types::SecuritySuite suite,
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
		std::array<Entry, kDynamicCapacity> dynamic_keys_{};
	};

	#if LICOM_ENABLE_KEY_PERMISSIONS
	namespace detail {
		constexpr KeyPermissions pick_perms(KeyPermissions fallback = perms::All) {
			return fallback;
		}
	} // namespace detail
#endif

} // namespace licom::security

/**
 * @brief Declares a shared (broadcast/unicast) KeyEntry.
 * @param id_val   Numeric key_id (u8).
 * @param key_arr  constexpr std::array<std::uint8_t, N> containing the key bytes.
 * @param ...      Optional KeyMetadata override.
 */
#define LICOM_DEFINE_KEY(id_val, key_arr, ...)                                                     \
	::licom::security::make_key_entry((id_val), (key_arr), ##__VA_ARGS__)

/**
 * @brief Declares a peer-scoped KeyEntry (peer_id = @p peer_val).
 * @param id_val   Numeric key_id (u8).
 * @param peer_val Target NodeId raw value (u16).
 * @param key_arr  constexpr std::array<std::uint8_t, N> containing the key bytes.
 * @param ...      Optional KeyPermissions override (used when LICOM_ENABLE_KEY_PERMISSIONS=1).
 */
#if LICOM_ENABLE_KEY_PERMISSIONS
#define LICOM_DEFINE_PEER_KEY(id_val, peer_val, key_arr, ...)                                      \
	::licom::security::make_key_entry((id_val), (key_arr), []() constexpr {                        \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.peer_id = ::licom::types::NodeId(peer_val);                                              \
		m.permissions = ::licom::security::detail::pick_perms(__VA_ARGS__);                        \
		return m;                                                                                  \
	}())
#else
#define LICOM_DEFINE_PEER_KEY(id_val, peer_val, key_arr, ...)                                      \
	::licom::security::make_key_entry((id_val), (key_arr), []() constexpr {                        \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.peer_id = ::licom::types::NodeId(peer_val);                                              \
		return m;                                                                                  \
	}())
#endif

/**
 * @brief Declares a HardwareId-scoped KeyEntry (hw_id = @p hwid_val).
 * @param id_val   Numeric key_id (u8).
 * @param hwid_val constexpr licom::types::HardwareId.
 * @param key_arr  constexpr std::array<std::uint8_t, N> containing the key bytes.
 * @param ...      Optional KeyPermissions override (used when LICOM_ENABLE_KEY_PERMISSIONS=1).
 */
#if LICOM_ENABLE_KEY_PERMISSIONS
#define LICOM_DEFINE_HWID_KEY(id_val, hwid_val, key_arr, ...)                                      \
	::licom::security::make_key_entry((id_val), (key_arr), [&]() constexpr {                       \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.hw_id = (hwid_val);                                                                      \
		m.permissions = ::licom::security::detail::pick_perms(__VA_ARGS__);                        \
		return m;                                                                                  \
	}())
#else
#define LICOM_DEFINE_HWID_KEY(id_val, hwid_val, key_arr, ...)                                      \
	::licom::security::make_key_entry((id_val), (key_arr), [&]() constexpr {                       \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.hw_id = (hwid_val);                                                                      \
		return m;                                                                                  \
	}())
#endif

/**
 * @brief Declares a tag-scoped KeyEntry (tag = @p tag_val).
 * @param id_val   Numeric key_id (u8).
 * @param tag_val  Target application tag (u8, from Capabilities::tag).
 * @param key_arr  constexpr std::array<std::uint8_t, N> containing the key bytes.
 * @param ...      Optional KeyPermissions override (used when LICOM_ENABLE_KEY_PERMISSIONS=1).
 */
#if LICOM_ENABLE_KEY_PERMISSIONS
#define LICOM_DEFINE_TAG_KEY(id_val, tag_val, key_arr, ...)                                        \
	::licom::security::make_key_entry((id_val), (key_arr), []() constexpr {                        \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.tag = static_cast<std::uint8_t>(tag_val);                                                \
		m.permissions = ::licom::security::detail::pick_perms(__VA_ARGS__);                        \
		return m;                                                                                  \
	}())
#else
#define LICOM_DEFINE_TAG_KEY(id_val, tag_val, key_arr, ...)                                        \
	::licom::security::make_key_entry((id_val), (key_arr), []() constexpr {                        \
		::licom::interfaces::KeyMetadata m{};                                                      \
		m.tag = static_cast<std::uint8_t>(tag_val);                                                \
		return m;                                                                                  \
	}())
#endif

/**
 * @brief Defines a compile-time KeyEntry table sized to the exact number of entries and binds it
 *        onto @p store via set_keys().
 * @param store Target licom::security::StaticKeyStore instance.
 * @param ...   One or more comma-separated LICOM_DEFINE_*_KEY(...) items.
 */
#define LICOM_DEFINE_KEYS(store, ...)                                                              \
	do {                                                                                           \
		static constexpr ::licom::security::KeyEntry licom_key_entries_[] = { __VA_ARGS__ };       \
		static constexpr std::size_t licom_key_count_ =                                            \
			sizeof(licom_key_entries_) / sizeof(licom_key_entries_[0]);                            \
		(store).set_keys(::licom::helpers::Span<const ::licom::security::KeyEntry>(                \
			licom_key_entries_, licom_key_count_));                                                \
	} while (0)

#endif // LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
