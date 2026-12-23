#pragma once

#include <cstdint>

#include "licom/status.hpp"
#include "licom/types/base.hpp"

namespace licom::interfaces {

	/**
	 * @brief Non-volatile storage interface for persisting the monotonic restart epoch
	 *        across reboots.
	 */
	class IStorage {
	public:
		virtual ~IStorage() = default;

		/** @brief Loads the last persisted epoch. Returns Status::NotFound on first boot. */
		[[nodiscard]] virtual Status load_epoch(types::RestartEpoch& out_epoch) = 0;

		/** @brief Persists @p epoch to non-volatile storage. */
		[[nodiscard]] virtual Status save_epoch(types::RestartEpoch epoch) = 0;
	};

} // namespace licom::interfaces
