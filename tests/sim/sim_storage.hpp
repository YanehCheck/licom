#pragma once

#include <cstddef>
#include <optional>

#include "licom/interfaces/storage.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"

namespace licom::sim {

	/**
	 * @brief In-memory IStorage implementation for testing epoch persistence.
	 */
	class SimStorage final : public interfaces::IStorage {
	public:
		[[nodiscard]] Status load_epoch(types::RestartEpoch& out_epoch) override {
			++load_count_;
			if (load_status_ != Status::Ok) {
				return load_status_;
			}
			if (!epoch_.has_value()) {
				return Status::NotFound;
			}
			out_epoch = *epoch_;
			return Status::Ok;
		}

		[[nodiscard]] Status save_epoch(types::RestartEpoch epoch) override {
			++save_count_;
			if (save_status_ != Status::Ok) {
				return save_status_;
			}
			epoch_ = epoch;
			return Status::Ok;
		}

		void clear() {
			epoch_.reset();
			load_count_ = 0u;
			save_count_ = 0u;
		}

		[[nodiscard]] bool has_epoch() const {
			return epoch_.has_value();
		}

		[[nodiscard]] types::RestartEpoch epoch() const {
			return epoch_.value_or(types::RestartEpoch{});
		}

		void set_epoch(types::RestartEpoch e) {
			epoch_ = e;
		}

		void set_load_status(Status s) {
			load_status_ = s;
		}

		void set_save_status(Status s) {
			save_status_ = s;
		}

		[[nodiscard]] std::size_t load_count() const {
			return load_count_;
		}

		[[nodiscard]] std::size_t save_count() const {
			return save_count_;
		}

	private:
		std::optional<types::RestartEpoch> epoch_{};
		Status load_status_ = Status::Ok;
		Status save_status_ = Status::Ok;
		std::size_t load_count_ = 0u;
		std::size_t save_count_ = 0u;
	};

} // namespace licom::sim

