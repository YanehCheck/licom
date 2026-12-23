#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#include "licom/interfaces/storage.hpp"

namespace licom::ports::win {

	/**
	 * @brief Simple binary file storage for persisting the restart epoch on disk.
	 */
	class FileStorage final : public interfaces::IStorage {
	public:
		explicit FileStorage(std::string path = "licom_epoch.bin") : path_(std::move(path)) {}

		[[nodiscard]] Status load_epoch(types::RestartEpoch& out_epoch) override {
			std::FILE* file = nullptr;
			if (fopen_s(&file, path_.c_str(), "rb") != 0 || file == nullptr) {
				return Status::NotFound;
			}
			std::uint8_t raw = 0u;
			const std::size_t read = std::fread(&raw, 1u, 1u, file);
			std::fclose(file);
			if (read != 1u) {
				return Status::NotFound;
			}
			out_epoch = types::RestartEpoch(raw);
			return Status::Ok;
		}

		[[nodiscard]] Status save_epoch(types::RestartEpoch epoch) override {
			std::FILE* file = nullptr;
			if (fopen_s(&file, path_.c_str(), "wb") != 0 || file == nullptr) {
				return Status::TransportError;
			}
			const std::uint8_t raw = epoch.raw();
			const std::size_t written = std::fwrite(&raw, 1u, 1u, file);
			std::fclose(file);
			return written == 1u ? Status::Ok : Status::TransportError;
		}

	private:
		std::string path_;
	};

} // namespace licom::ports::win
