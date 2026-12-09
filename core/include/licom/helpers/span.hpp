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

		constexpr pointer data() const { return data_; }
		constexpr std::size_t size() const { return size_; }
		constexpr bool empty() const { return size_ == 0; }
		constexpr reference operator[](std::size_t i) const { return data_[i]; }

	private:
		pointer data_ = nullptr;
		std::size_t size_ = 0;
	};

}  // namespace licom::helpers
