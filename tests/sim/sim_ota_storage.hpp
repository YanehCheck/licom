#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

#include "licom/helpers/endian.hpp"
#include "licom/helpers/span.hpp"
#include "licom/interfaces/ota_storage.hpp"
#include "licom/status.hpp"

namespace licom::sim {

	/**
	 * @brief In-memory IOtaStorage implementation for OTA simulation tests.
	 * @details Computes IEEE 802.3 CRC-32 over the staged image for digest verification.
	 */
	class SimOtaStorage final : public interfaces::IOtaStorage {
	public:
		static std::uint32_t compute_crc32(helpers::Span<const std::uint8_t> data) {
			std::uint32_t crc = 0xFFFFFFFFu;
			for (std::uint8_t b : data) {
				crc ^= b;
				for (int i = 0; i < 8; ++i) {
					const std::uint32_t mask = -(crc & 1u);
					crc = (crc >> 1u) ^ (0xEDB88320u & mask);
				}
			}
			return ~crc;
		}

		[[nodiscard]] Status begin(std::uint32_t image_size, std::uint32_t target_version,
		                           helpers::Span<const std::uint8_t> /*digest*/,
		                           std::uint16_t& out_max_chunk) override {
			++begin_calls;
			if (force_begin_status != Status::Ok) {
				return force_begin_status;
			}
			if (in_use) {
				return Status::Busy;
			}
			if (image_size == 0u || image_size > max_capacity) {
				return Status::NoResources;
			}
			in_use = true;
			staged.assign(image_size, 0xFFu);
			expected_size = image_size;
			pending_version = target_version;
			out_max_chunk = max_chunk_limit;
			return Status::Ok;
		}

		[[nodiscard]] Status write_chunk(std::uint32_t offset,
		                                 helpers::Span<const std::uint8_t> data) override {
			++write_calls;
			if (force_write_status != Status::Ok) {
				return force_write_status;
			}
			if (!in_use || offset + data.size() > staged.size()) {
				return Status::BadValue;
			}
			if (!data.empty()) {
				std::memcpy(staged.data() + offset, data.data(), data.size());
			}
			return Status::Ok;
		}

		[[nodiscard]] Status verify(helpers::Span<const std::uint8_t> expected_digest) override {
			++verify_calls;
			if (force_verify_status != Status::Ok) {
				return force_verify_status;
			}
			if (!in_use || staged.size() != expected_size || expected_digest.size() != 4u) {
				return Status::BadValue;
			}
			const std::uint32_t actual =
				compute_crc32(helpers::Span<const std::uint8_t>(staged.data(), staged.size()));
			const std::uint32_t expected = helpers::load_le32(expected_digest.data());
			return actual == expected ? Status::Ok : Status::BadValue;
		}

		[[nodiscard]] Status mark_bootable(std::uint32_t target_version) override {
			++mark_bootable_calls;
			if (!in_use) {
				return Status::BadValue;
			}
			bootable = true;
			bootable_version = target_version;
			bootable_image = staged;
			in_use = false;
			return Status::Ok;
		}

		void abort() override {
			++abort_calls;
			in_use = false;
			staged.clear();
			expected_size = 0u;
			pending_version = 0u;
		}

		std::uint32_t max_capacity = 65536u;
		std::uint16_t max_chunk_limit = 1024u;

		Status force_begin_status = Status::Ok;
		Status force_write_status = Status::Ok;
		Status force_verify_status = Status::Ok;

		bool in_use = false;
		std::vector<std::uint8_t> staged{};
		std::uint32_t expected_size = 0u;
		std::uint32_t pending_version = 0u;

		bool bootable = false;
		std::uint32_t bootable_version = 0u;
		std::vector<std::uint8_t> bootable_image{};

		std::uint32_t begin_calls = 0u;
		std::uint32_t write_calls = 0u;
		std::uint32_t verify_calls = 0u;
		std::uint32_t mark_bootable_calls = 0u;
		std::uint32_t abort_calls = 0u;
	};

} // namespace licom::sim

