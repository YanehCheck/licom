#pragma once

#include <cstdint>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"

namespace licom::interfaces {

	/**
	 * @brief Abstract staging storage interface for the OTA (srv=5) firmware update service.
	 * @details Implementations manage a single staging slot for receiving, verifying, and
	 *          activating firmware images without heap allocation in core.
	 */
	class IOtaStorage {
	public:
		virtual ~IOtaStorage() = default;

		/**
		 * @brief Allocates or erases a staging slot for a new firmware image.
		 * @param image_size     Total image size in bytes.
		 * @param target_version Target firmware version advertised by BEGIN.
		 * @param digest         Expected image digest bytes (e.g. SHA-256 or CRC-32).
		 * @param out_max_chunk  Maximum chunk size (bytes) supported by this storage backend.
		 * @return Status::Ok on success; Status::NoResources if image is too large or storage
		 *         is unavailable; Status::Busy if a slot is already in use.
		 */
		[[nodiscard]] virtual Status begin(std::uint32_t image_size, std::uint32_t target_version,
		                                   helpers::Span<const std::uint8_t> digest,
		                                   std::uint16_t& out_max_chunk) = 0;

		/**
		 * @brief Writes a contiguous firmware chunk at zero-based @p offset.
		 * @return Status::Ok on success, or an error Status on flash/write failure.
		 */
		[[nodiscard]] virtual Status write_chunk(std::uint32_t offset,
		                                         helpers::Span<const std::uint8_t> data) = 0;

		/**
		 * @brief Verifies the complete staged image against @p expected_digest.
		 * @return Status::Ok if valid; any error Status if verification fails.
		 */
		[[nodiscard]] virtual Status
		verify(helpers::Span<const std::uint8_t> expected_digest) = 0;

		/**
		 * @brief Marks the verified staged image as bootable for the next reset.
		 * @return Status::Ok on success, or an error Status if activation fails.
		 */
		[[nodiscard]] virtual Status mark_bootable(std::uint32_t target_version) = 0;

		/**
		 * @brief Discards any staged image and releases the staging slot.
		 */
		virtual void abort() = 0;
	};

} // namespace licom::interfaces

