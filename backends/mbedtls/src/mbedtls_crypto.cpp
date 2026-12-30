#include "licom/mbedtls_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstring>

#include "licom/config.hpp"

#if LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY || LICOM_ENABLE_SUITE_AES128_GCM_AEAD
#include <mbedtls/gcm.h>
#endif

#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY || LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD
#include <mbedtls/chachapoly.h>
#endif

namespace licom::backends {

	namespace {
		constexpr std::size_t kNonceBytes = 12u;
		constexpr std::size_t kTagBytes = 16u;
		constexpr std::size_t kAes128KeyBytes = 16u;
		constexpr std::size_t kChaChaKeyBytes = 32u;

		void zero_bytes(std::uint8_t* ptr, std::size_t len) noexcept {
			volatile std::uint8_t* v = ptr;
			for (std::size_t i = 0u; i < len; ++i) {
				v[i] = 0u;
			}
		}

		[[nodiscard]] bool ct_equal(const std::uint8_t* a, const std::uint8_t* b,
		                            std::size_t len) noexcept {
			std::uint8_t diff = 0u;
			for (std::size_t i = 0u; i < len; ++i) {
				diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
			}
			return diff == 0u;
		}
	} // namespace

	MbedTlsCryptoBackend::MbedTlsCryptoBackend(const interfaces::IKeyStore& key_store)
		: key_store_(key_store) {}

	bool MbedTlsCryptoBackend::supports(types::SecuritySuite suite) const noexcept {
		switch (suite.raw()) {
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY
			case 2u:
				return true;
#endif
#if LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY
			case 3u:
				return true;
#endif
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD
			case 4u:
				return true;
#endif
#if LICOM_ENABLE_SUITE_AES128_GCM_AEAD
			case 5u:
				return true;
#endif
			default:
				return false;
		}
	}

	Status MbedTlsCryptoBackend::seal(types::SecuritySuite suite, std::uint8_t key_id,
	                                  helpers::Span<const std::uint8_t> nonce,
	                                  helpers::Span<const std::uint8_t> aad,
	                                  helpers::Span<std::uint8_t> payload,
	                                  helpers::Span<std::uint8_t> tag_out) {
		if (!supports(suite) || nonce.size() != kNonceBytes || tag_out.size() != kTagBytes) {
			return Status::Security;
		}

		std::array<std::uint8_t, config::kMaxSecurityKeyLength> key{};
		std::size_t key_len = 0u;
		const Status ks = key_store_.find_key(
			key_id, helpers::Span<std::uint8_t>(key.data(), key.size()), key_len);
		if (ks != Status::Ok) {
			zero_bytes(key.data(), key.size());
			return Status::Security;
		}

		Status result = Status::Security;

		switch (suite.raw()) {
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY
			case 2u: {
				if (key_len == kChaChaKeyBytes) {
					mbedtls_chachapoly_context ctx;
					mbedtls_chachapoly_init(&ctx);
					if (mbedtls_chachapoly_setkey(&ctx, key.data()) == 0 &&
					    mbedtls_chachapoly_starts(&ctx, nonce.data(), MBEDTLS_CHACHAPOLY_ENCRYPT) ==
					        0 &&
					    mbedtls_chachapoly_update_aad(&ctx, aad.data(), aad.size()) == 0 &&
					    mbedtls_chachapoly_update_aad(&ctx, payload.data(), payload.size()) == 0 &&
					    mbedtls_chachapoly_finish(&ctx, tag_out.data()) == 0) {
						result = Status::Ok;
					}
					mbedtls_chachapoly_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY
			case 3u: {
				if (key_len == kAes128KeyBytes) {
					mbedtls_gcm_context ctx;
					mbedtls_gcm_init(&ctx);
					if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 128u) == 0 &&
					    mbedtls_gcm_starts(&ctx, MBEDTLS_GCM_ENCRYPT, nonce.data(), nonce.size()) ==
					        0 &&
					    mbedtls_gcm_update_ad(&ctx, aad.data(), aad.size()) == 0 &&
					    mbedtls_gcm_update_ad(&ctx, payload.data(), payload.size()) == 0) {
						std::size_t out_len = 0u;
						if (mbedtls_gcm_finish(&ctx, nullptr, 0u, &out_len, tag_out.data(),
						                       tag_out.size()) == 0) {
							result = Status::Ok;
						}
					}
					mbedtls_gcm_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD
			case 4u: {
				if (key_len == kChaChaKeyBytes) {
					mbedtls_chachapoly_context ctx;
					mbedtls_chachapoly_init(&ctx);
					if (mbedtls_chachapoly_setkey(&ctx, key.data()) == 0 &&
					    mbedtls_chachapoly_encrypt_and_tag(&ctx, payload.size(), nonce.data(),
					                                       aad.data(), aad.size(), payload.data(),
					                                       payload.data(), tag_out.data()) == 0) {
						result = Status::Ok;
					}
					mbedtls_chachapoly_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_AES128_GCM_AEAD
			case 5u: {
				if (key_len == kAes128KeyBytes) {
					mbedtls_gcm_context ctx;
					mbedtls_gcm_init(&ctx);
					if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 128u) == 0 &&
					    mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, payload.size(),
					                              nonce.data(), nonce.size(), aad.data(),
					                              aad.size(), payload.data(), payload.data(),
					                              tag_out.size(), tag_out.data()) == 0) {
						result = Status::Ok;
					}
					mbedtls_gcm_free(&ctx);
				}
				break;
			}
#endif
			default:
				break;
		}

		zero_bytes(key.data(), key.size());
		return result;
	}

	Status MbedTlsCryptoBackend::open(types::SecuritySuite suite, std::uint8_t key_id,
	                                  helpers::Span<const std::uint8_t> nonce,
	                                  helpers::Span<const std::uint8_t> aad,
	                                  helpers::Span<std::uint8_t> payload,
	                                  helpers::Span<const std::uint8_t> tag) {
		if (!supports(suite) || nonce.size() != kNonceBytes || tag.size() != kTagBytes) {
			return Status::Security;
		}

		std::array<std::uint8_t, config::kMaxSecurityKeyLength> key{};
		std::size_t key_len = 0u;
		const Status ks = key_store_.find_key(
			key_id, helpers::Span<std::uint8_t>(key.data(), key.size()), key_len);
		if (ks != Status::Ok) {
			zero_bytes(key.data(), key.size());
			return Status::Security;
		}

		Status result = Status::Security;

		switch (suite.raw()) {
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AUTH_ONLY
			case 2u: {
				if (key_len == kChaChaKeyBytes) {
					std::array<std::uint8_t, kTagBytes> computed{};
					mbedtls_chachapoly_context ctx;
					mbedtls_chachapoly_init(&ctx);
					if (mbedtls_chachapoly_setkey(&ctx, key.data()) == 0 &&
					    mbedtls_chachapoly_starts(&ctx, nonce.data(), MBEDTLS_CHACHAPOLY_DECRYPT) ==
					        0 &&
					    mbedtls_chachapoly_update_aad(&ctx, aad.data(), aad.size()) == 0 &&
					    mbedtls_chachapoly_update_aad(&ctx, payload.data(), payload.size()) == 0 &&
					    mbedtls_chachapoly_finish(&ctx, computed.data()) == 0 &&
					    ct_equal(computed.data(), tag.data(), kTagBytes)) {
						result = Status::Ok;
					}
					mbedtls_chachapoly_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_AES128_GMAC_AUTH_ONLY
			case 3u: {
				if (key_len == kAes128KeyBytes) {
					std::array<std::uint8_t, kTagBytes> computed{};
					mbedtls_gcm_context ctx;
					mbedtls_gcm_init(&ctx);
					if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 128u) == 0 &&
					    mbedtls_gcm_starts(&ctx, MBEDTLS_GCM_DECRYPT, nonce.data(), nonce.size()) ==
					        0 &&
					    mbedtls_gcm_update_ad(&ctx, aad.data(), aad.size()) == 0 &&
					    mbedtls_gcm_update_ad(&ctx, payload.data(), payload.size()) == 0) {
						std::size_t out_len = 0u;
						if (mbedtls_gcm_finish(&ctx, nullptr, 0u, &out_len, computed.data(),
						                       computed.size()) == 0 &&
						    ct_equal(computed.data(), tag.data(), kTagBytes)) {
							result = Status::Ok;
						}
					}
					mbedtls_gcm_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_CHACHA20_POLY1305_AEAD
			case 4u: {
				if (key_len == kChaChaKeyBytes) {
					mbedtls_chachapoly_context ctx;
					mbedtls_chachapoly_init(&ctx);
					if (mbedtls_chachapoly_setkey(&ctx, key.data()) == 0 &&
					    mbedtls_chachapoly_auth_decrypt(&ctx, payload.size(), nonce.data(),
					                                    aad.data(), aad.size(), tag.data(),
					                                    payload.data(), payload.data()) == 0) {
						result = Status::Ok;
					}
					mbedtls_chachapoly_free(&ctx);
				}
				break;
			}
#endif
#if LICOM_ENABLE_SUITE_AES128_GCM_AEAD
			case 5u: {
				if (key_len == kAes128KeyBytes) {
					mbedtls_gcm_context ctx;
					mbedtls_gcm_init(&ctx);
					if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 128u) == 0 &&
					    mbedtls_gcm_auth_decrypt(&ctx, payload.size(), nonce.data(), nonce.size(),
					                             aad.data(), aad.size(), tag.data(), tag.size(),
					                             payload.data(), payload.data()) == 0) {
						result = Status::Ok;
					}
					mbedtls_gcm_free(&ctx);
				}
				break;
			}
#endif
			default:
				break;
		}

		zero_bytes(key.data(), key.size());
		return result;
	}

} // namespace licom::backends

