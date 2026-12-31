#if LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE

#include "licom/security/key_store.hpp"

#include <cstring>

namespace licom::security {

	Status StaticKeyStore::add_key(std::uint8_t key_id, helpers::Span<const std::uint8_t> key,
	                               const interfaces::KeyMetadata& meta) {
		if (key.empty() || key.size() > config::kMaxSecurityKeyLength) {
			return Status::BadValue;
		}

		for (const auto& entry : static_keys_) {
			if (entry.key_id == key_id) {
				return Status::AlreadyExists;
			}
		}

		Entry* free_slot = nullptr;
		for (auto& entry : dynamic_keys_) {
			if (entry.occupied) {
				if (entry.key_id == key_id) {
					return Status::AlreadyExists;
				}
			}
			else if (free_slot == nullptr) {
				free_slot = &entry;
			}
		}

		if (free_slot == nullptr) {
			return Status::NoResources;
		}

		free_slot->occupied = true;
		free_slot->key_id = key_id;
		free_slot->key_len = static_cast<std::uint8_t>(key.size());
		free_slot->key.fill(0u);
		std::memcpy(free_slot->key.data(), key.data(), key.size());
		free_slot->meta = meta;
		return Status::Ok;
	}

	Status StaticKeyStore::remove_key(std::uint8_t key_id) {
		for (auto& entry : dynamic_keys_) {
			if (entry.occupied && entry.key_id == key_id) {
				entry.key.fill(0u);
				entry.key_len = 0u;
				entry.key_id = 0u;
				entry.meta = {};
				entry.occupied = false;
				return Status::Ok;
			}
		}
		return Status::NotFound;
	}

	void StaticKeyStore::clear() {
		static_keys_ = {};
		for (auto& entry : dynamic_keys_) {
			entry.key.fill(0u);
			entry.key_len = 0u;
			entry.key_id = 0u;
			entry.meta = {};
			entry.occupied = false;
		}
	}

	std::size_t StaticKeyStore::count() const {
		std::size_t n = static_keys_.size();
		for (const auto& entry : dynamic_keys_) {
			if (entry.occupied) {
				++n;
			}
		}
		return n;
	}

	Status StaticKeyStore::find_key(std::uint8_t key_id, helpers::Span<std::uint8_t> key_out,
	                                std::size_t& out_len, interfaces::KeyMetadata* out_meta) const {
		for (const auto& entry : static_keys_) {
			if (entry.key_id != key_id) {
				continue;
			}
			const std::size_t len = entry.key_len;
			if (key_out.size() < len) {
				return Status::BufferFull;
			}
			std::memcpy(key_out.data(), entry.key.data(), len);
			out_len = len;
			if (out_meta != nullptr) {
				*out_meta = entry.meta;
			}
			return Status::Ok;
		}

		for (const auto& entry : dynamic_keys_) {
			if (!entry.occupied || entry.key_id != key_id) {
				continue;
			}
			const std::size_t len = entry.key_len;
			if (key_out.size() < len) {
				return Status::BufferFull;
			}
			std::memcpy(key_out.data(), entry.key.data(), len);
			out_len = len;
			if (out_meta != nullptr) {
				*out_meta = entry.meta;
			}
			return Status::Ok;
		}
		return Status::NotFound;
	}

	Status StaticKeyStore::select_tx_key(types::NodeId dest, types::SecuritySuite suite,
	                                     std::uint8_t& out_key_id) const {
		return select_tx_key(interfaces::KeyPeerContext{ dest, {}, 0u }, suite, out_key_id);
	}

	Status StaticKeyStore::select_tx_key(const interfaces::KeyPeerContext& peer,
	                                     types::SecuritySuite suite,
	                                     std::uint8_t& out_key_id) const {
		bool found = false;
		std::uint8_t best_specificity = 0u;
		std::uint8_t best_key_id = 0u;

		for (const auto& entry : static_keys_) {
			if (!entry.meta.allows(peer, suite, true)) {
				continue;
			}
			const std::uint8_t spec = entry.meta.specificity();
			if (!found || spec > best_specificity) {
				found = true;
				best_specificity = spec;
				best_key_id = entry.key_id;
				if (spec == 3u) {
					out_key_id = best_key_id;
					return Status::Ok;
				}
			}
		}

		for (const auto& entry : dynamic_keys_) {
			if (!entry.occupied || !entry.meta.allows(peer, suite, true)) {
				continue;
			}
			const std::uint8_t spec = entry.meta.specificity();
			if (!found || spec > best_specificity) {
				found = true;
				best_specificity = spec;
				best_key_id = entry.key_id;
				if (spec == 3u) {
					// hw_id is the highest possible specificity.
					break;
				}
			}
		}

		if (found) {
			out_key_id = best_key_id;
			return Status::Ok;
		}
		return Status::NotFound;
	}

} // namespace licom::security

#endif // LICOM_ENABLE_SECURITY && LICOM_INCLUDE_DEFAULT_STATIC_KEYSTORE
