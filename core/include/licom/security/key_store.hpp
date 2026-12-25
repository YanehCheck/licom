#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/interfaces/key_store.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/security.hpp"

namespace licom::security {

	/**
	 * @brief Fixed-capacity, allocation-free IKeyStore for pre-shared keys.
	 * @details Prefers peer-scoped keys over shared keys when selecting a TX key.
	 */
	class StaticKeyStore final : public interfaces::IKeyStore {
	public:
		inline static constexpr std::size_t kCapacity = 16u;

		StaticKeyStore() = default;

		/**
		 * @brief Registers a pre-shared key under @p key_id.
		 * @return Status::Ok, Status::BadValue if @p key is empty or exceeds kMaxKeyBytes,
		 *         Status::AlreadyExists if @p key_id is already registered, or
		 *         Status::NoResources if the store is full.
		 */
		[[nodiscard]] Status add_key(std::uint8_t key_id, helpers::Span<const std::uint8_t> key,
		                             const interfaces::KeyMetadata& meta = {});

		/** @brief Removes @p key_id and zeroes its stored key material. */
		[[nodiscard]] Status remove_key(std::uint8_t key_id);

		/** @brief Removes all keys and zeroes all stored key material. */
		void clear();

		/** @brief Returns the number of currently registered keys. */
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
			std::array<std::uint8_t, kMaxKeyBytes> key{};
			interfaces::KeyMetadata meta{};
		};

		std::array<Entry, kCapacity> entries_{};
	};

} // namespace licom::security

