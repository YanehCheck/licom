#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/helpers/endian.hpp"

namespace licom::wire {
	class Reader {
	public:
		constexpr Reader(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}
		explicit constexpr Reader(helpers::Span<const std::uint8_t> data) : data_(data.data()), size_(data.size()) {}

		constexpr std::size_t remaining() const { return size_ - position_; }

		[[nodiscard]] Status u8(std::uint8_t& out) {
			if (remaining() < 1)
				return Status::Truncated;
			out = data_[position_++];
			return Status::Ok;
		}

		[[nodiscard]] Status peek_u8(std::uint8_t& out) const {
			if (remaining() < 1)
				return Status::Truncated;
			out = data_[position_];
			return Status::Ok;
		}

		[[nodiscard]] Status u16(std::uint16_t& out) {
			if (remaining() < 2)
				return Status::Truncated;
			out = helpers::load_le16(data_ + position_);
			position_ += 2;
			return Status::Ok;
		}

		[[nodiscard]] Status u32(std::uint32_t& out) {
			if (remaining() < 4)
				return Status::Truncated;
			out = helpers::load_le32(data_ + position_);
			position_ += 4;
			return Status::Ok;
		}

		[[nodiscard]] Status u64(std::uint64_t& out) {
			if (remaining() < 8)
				return Status::Truncated;
			out = helpers::load_le64(data_ + position_);
			position_ += 8;
			return Status::Ok;
		}

		[[nodiscard]] Status bytes(std::size_t n, helpers::Span<const std::uint8_t>& out) {
			if (remaining() < n)
				return Status::Truncated;
			out = helpers::Span<const std::uint8_t>(data_ + position_, n);
			position_ += n;
			return Status::Ok;
		}

	private:
		const std::uint8_t* data_;
		std::size_t size_;
		std::size_t position_ = 0;
	};
}  // namespace licom::wire
