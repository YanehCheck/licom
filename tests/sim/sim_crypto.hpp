#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/interfaces/crypto.hpp"
#include "licom/status.hpp"
#include "licom/types/security.hpp"

namespace licom::sim {

	/**
	 * @brief Deterministic fake ICryptoBackend for protocol/tamper tests.
	 * @details Derives a keyed tag over (suite, key_id, nonce, aad, payload) and XORs
	 *          payload with a deterministic keystream for AEAD suites.
	 */
	class SimCryptoBackend final : public interfaces::ICryptoBackend {
	public:
		explicit SimCryptoBackend(std::uint8_t supported_mask = 0x3Cu)
			: supported_mask_(supported_mask) {}

		void set_supported_mask(std::uint8_t mask) {
			supported_mask_ = mask;
		}

		void set_force_seal_fail(bool fail) {
			force_seal_fail_ = fail;
		}

		void set_force_open_fail(bool fail) {
			force_open_fail_ = fail;
		}

		[[nodiscard]] bool supports(types::SecuritySuite suite) const override {
			const std::uint8_t raw = suite.raw();
			if (raw >= 8u) {
				return false;
			}
			return (supported_mask_ & static_cast<std::uint8_t>(1u << raw)) != 0u;
		}

		[[nodiscard]] Status seal(types::SecuritySuite suite, std::uint8_t key_id,
		                          helpers::Span<const std::uint8_t> nonce,
		                          helpers::Span<const std::uint8_t> aad,
		                          helpers::Span<std::uint8_t> payload,
		                          helpers::Span<std::uint8_t> tag_out) override {
			if (force_seal_fail_) {
				return Status::Security;
			}
			if (!supports(suite) || nonce.size() != 12u || aad.size() != 14u ||
			    tag_out.size() != suite.tag_length()) {
				return Status::BadValue;
			}

			const auto expected = compute_tag(suite, key_id, nonce, aad, payload);
			for (std::size_t i = 0u; i < tag_out.size(); ++i) {
				tag_out[i] = expected[i];
			}

			if (suite.is_aead()) {
				xor_keystream(key_id, nonce, payload);
			}
			return Status::Ok;
		}

		[[nodiscard]] Status open(types::SecuritySuite suite, std::uint8_t key_id,
		                          helpers::Span<const std::uint8_t> nonce,
		                          helpers::Span<const std::uint8_t> aad,
		                          helpers::Span<std::uint8_t> payload,
		                          helpers::Span<const std::uint8_t> tag) override {
			if (force_open_fail_) {
				return Status::Security;
			}
			if (!supports(suite) || nonce.size() != 12u || aad.size() != 14u ||
			    tag.size() != suite.tag_length()) {
				return Status::BadValue;
			}

			if (suite.is_aead()) {
				xor_keystream(key_id, nonce, payload);
			}

			const auto expected = compute_tag(suite, key_id, nonce, aad, payload);
			std::uint8_t diff = 0u;
			for (std::size_t i = 0u; i < tag.size(); ++i) {
				diff |= static_cast<std::uint8_t>(tag[i] ^ expected[i]);
			}
			if (diff != 0u) {
				// Restore payload if AEAD verification failed so caller sees no silent decrypt.
				if (suite.is_aead()) {
					xor_keystream(key_id, nonce, payload);
				}
				return Status::Security;
			}
			return Status::Ok;
		}

	private:
		static void xor_keystream(std::uint8_t key_id, helpers::Span<const std::uint8_t> nonce,
		                          helpers::Span<std::uint8_t> payload) {
			std::uint64_t state = 0xCBF29CE484222325ULL ^ key_id;
			for (std::size_t i = 0u; i < nonce.size(); ++i) {
				state ^= nonce[i];
				state *= 0x100000001B3ULL;
			}
			for (std::size_t i = 0u; i < payload.size(); ++i) {
				state ^= state >> 12;
				state ^= state << 25;
				state ^= state >> 27;
				const std::uint8_t ks = static_cast<std::uint8_t>((state * 0x2545F4914F6CDD1DULL) >> 56);
				payload[i] ^= ks;
			}
		}

		static std::array<std::uint8_t, 16u> compute_tag(types::SecuritySuite suite,
		                                                  std::uint8_t key_id,
		                                                  helpers::Span<const std::uint8_t> nonce,
		                                                  helpers::Span<const std::uint8_t> aad,
		                                                  helpers::Span<const std::uint8_t> payload) {
			std::uint64_t h1 = 0xCBF29CE484222325ULL;
			std::uint64_t h2 = 0x9E3779B97F4A7C15ULL;
			auto mix = [&](std::uint8_t b) {
				h1 ^= b;
				h1 *= 0x100000001B3ULL;
				h2 = (h2 ^ b) * 0xBF58476D1CE4E5B9ULL;
				h2 ^= h2 >> 31;
			};

			mix(suite.raw());
			mix(key_id);
			for (std::size_t i = 0u; i < nonce.size(); ++i) {
				mix(nonce[i]);
			}
			for (std::size_t i = 0u; i < aad.size(); ++i) {
				mix(aad[i]);
			}
			for (std::size_t i = 0u; i < payload.size(); ++i) {
				mix(payload[i]);
			}

			std::array<std::uint8_t, 16u> out{};
			for (std::size_t i = 0u; i < 8u; ++i) {
				out[i] = static_cast<std::uint8_t>((h1 >> (i * 8u)) & 0xFFu);
				out[8u + i] = static_cast<std::uint8_t>((h2 >> (i * 8u)) & 0xFFu);
			}
			return out;
		}

		std::uint8_t supported_mask_;
		bool force_seal_fail_ = false;
		bool force_open_fail_ = false;
	};

} // namespace licom::sim
