#pragma once

#include <cstdint>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <bcrypt.h>
#include <windows.h>

#include "licom/interfaces/random.hpp"

namespace licom::ports::win {

	/**
	 * @brief Cryptographically strong random generator backed by BCryptGenRandom.
	 */
	class WinRandom final : public interfaces::IRandom {
	public:
		[[nodiscard]] Status fill(helpers::Span<std::uint8_t> out) override {
			if (out.empty()) {
				return Status::Ok;
			}
			const NTSTATUS status =
				BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
			                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
			return BCRYPT_SUCCESS(status) ? Status::Ok : Status::TransportError;
		}
	};

} // namespace licom::ports::win
