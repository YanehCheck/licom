#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/helpers/endian.hpp"

namespace licom::wire {
	class Writer {
	public:
		constexpr Writer(std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

		constexpr bool ok() const { return !failed_; }
		constexpr std::size_t size() const { return position_; }

		void u8(std::uint8_t v) {
			if (!reserve(1))
				return;
			data_[position_++] = v;
		}

		void u16(std::uint16_t v) {
			if (!reserve(2))
				return;
			helpers::store_le16(data_ + position_, v);
			position_ += 2;
		}

		void u32(std::uint32_t v) {
			if (!reserve(4))
				return;
			helpers::store_le32(data_ + position_, v);
			position_ += 4;
		}

		void u64(std::uint64_t v) {
			if (!reserve(8))
				return;
			helpers::store_le64(data_ + position_, v);
			position_ += 8;
		}

		void bytes(helpers::Span<const std::uint8_t> in) {
			if (!reserve(in.size()))
				return;
			if (in.size() != 0)
				std::memcpy(data_ + position_, in.data(), in.size());
			position_ += in.size();
		}

	private:
		bool reserve(std::size_t n) {
			if (failed_ || size_ - position_ < n) {
				failed_ = true;
				return false;
			}
			return true;
		}

		std::uint8_t* data_;
		std::size_t size_;
		std::size_t position_ = 0;
		bool failed_ = false;
	};

}  // namespace licom::wire
