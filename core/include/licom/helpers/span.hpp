#pragma once

#include <cstddef>

namespace licom::helpers {
	template <typename T>
	class Span final {
	public:
		using element_type = T;
		using pointer = T*;
		using reference = T&;

		constexpr Span() = default;
		constexpr Span(pointer data, std::size_t size) : data_(data), size_(size) {}

		template <std::size_t N>
		constexpr Span(element_type (&arr)[N]) : data_(arr), size_(N) {}

		template <typename U, typename = std::enable_if_t<
								  std::is_const_v<T> && std::is_same_v<std::remove_const_t<T>, U>>>
		constexpr Span(const Span<U>& other) : data_(other.data()), size_(other.size()) {}

		constexpr pointer data() const { return data_; }
		constexpr std::size_t size() const { return size_; }
		constexpr bool empty() const { return size_ == 0; }
		constexpr pointer begin() const { return data_; }
		constexpr pointer end() const { return data_ + size_; }
		constexpr reference operator[](std::size_t i) const { return data_[i]; }

		/** @brief Returns a non-owning sub-view starting at @p offset. */
		constexpr Span subspan(std::size_t offset) const {
			return offset >= size_ ? Span{} : Span(data_ + offset, size_ - offset);
		}

		/** @brief Returns a non-owning sub-view of at most @p count elements starting at @p offset.
		 */
		constexpr Span subspan(std::size_t offset, std::size_t count) const {
			if (offset >= size_) {
				return Span{};
			}
			const std::size_t avail = size_ - offset;
			return Span(data_ + offset, count < avail ? count : avail);
		}

	private:
		pointer data_ = nullptr;
		std::size_t size_ = 0;
	};

}  // namespace licom::helpers
