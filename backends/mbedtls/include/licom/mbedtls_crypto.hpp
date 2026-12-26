#pragma once

#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/interfaces/crypto.hpp"
#include "licom/interfaces/key_store.hpp"
#include "licom/status.hpp"
#include "licom/types/security.hpp"

namespace licom::backends {

	class MbedTlsCryptoBackend final : public interfaces::ICryptoBackend {
	public:
		explicit MbedTlsCryptoBackend(const interfaces::IKeyStore& key_store);

		[[nodiscard]] bool supports(types::SecuritySuite suite) const noexcept override;

		[[nodiscard]] Status seal(types::SecuritySuite suite, std::uint8_t key_id,
		                          helpers::Span<const std::uint8_t> nonce,
		                          helpers::Span<const std::uint8_t> aad,
		                          helpers::Span<std::uint8_t> payload,
		                          helpers::Span<std::uint8_t> tag_out) override;

		[[nodiscard]] Status open(types::SecuritySuite suite, std::uint8_t key_id,
		                          helpers::Span<const std::uint8_t> nonce,
		                          helpers::Span<const std::uint8_t> aad,
		                          helpers::Span<std::uint8_t> payload,
		                          helpers::Span<const std::uint8_t> tag) override;

	private:
		const interfaces::IKeyStore& key_store_;
	};

} // namespace licom::backends
