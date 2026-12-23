#pragma once

#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"

namespace licom::interfaces {

	/**
	 * @brief Entropy source for dynamic ID probing, startup/retry jitter, and initial
	 *        crypto_seq values.
	 */
	class IRandom {
	public:
		virtual ~IRandom() = default;

		/** @brief Fills @p out with random bytes. */
		[[nodiscard]] virtual Status fill(helpers::Span<std::uint8_t> out) = 0;
	};

} // namespace licom::interfaces
