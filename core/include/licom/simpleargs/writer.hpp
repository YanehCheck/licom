#pragma once

#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <type_traits>

#include "licom/simpleargs/type.hpp"
#include "licom/helpers/span.hpp"
#include "licom/wire/writer.hpp"

namespace licom::simpleargs {

	/** @brief Returns encoded byte size for a Void or fixed-width scalar SimpleArgs value. */
	constexpr std::size_t encoded_size(Type t) {
		if (t == Type::Tag::Void) {
			return 1;
		}
		const std::size_t width = t.fixed_size();
		return width == 0 ? 0 : (1 + width);
	}

	/** @brief Returns encoded byte size for a Str value of n bytes (1 tag + 2 len + n data). */
	constexpr std::size_t encoded_size_str(std::size_t n) {
		return 1 + 2 + n;
	}

	/** @brief Returns encoded byte size for a Bytes value of n bytes (1 tag + 2 len + n data). */
	constexpr std::size_t encoded_size_bytes(std::size_t n) {
		return 1 + 2 + n;
	}

	/**
	 * @brief Returns encoded byte size for a homogeneous array (1 tag + 1 elem_tag + 2 count +
	 * data).
	 * @details Returns 0 if element_type is not a valid array element type.
	 */
	constexpr std::size_t encoded_size_array(Type element_type, std::size_t count) {
		return element_type.is_valid_element() ? (1 + 1 + 2 + count * element_type.fixed_size())
		                                       : 0;
	}

	/**
	 * @brief Sequential non-allocating encoder for SimpleArgs payloads (Section 5).
	 * @details Writer failure is sticky; callers should check ok() after encoding.
	 */
	class ArgsWriter final {
	public:
		/** @brief Constructs an ArgsWriter backed by an existing wire::Writer. */
		explicit ArgsWriter(wire::Writer& out) : out_(out) {}

		/** @brief Returns true if no encoding error or writer overflow has occurred. */
		constexpr bool ok() const {
			return !failed_ && out_.ok();
		}

		/** @brief Encodes a Void (0x00) tag byte. */
		void put_void();

		/**
		 * @brief Encodes a typed scalar/Half value, or appends an element if inside an array.
		 * @param value Value to encode.
		 */
		template <typename T> void put(T value) {
			if (!ok()) {
				return;
			}
			if (streaming_) {
				put_element(value);
				return;
			}
			const Type type = type_of_v<T>;
			out_.u8(type.raw());
			write_scalar_payload_(type, value);
			if (!out_.ok()) {
				failed_ = true;
			}
		}

		/**
		 * @brief Encodes a Str (0x0D) value from a string_view.
		 * @param s UTF-8 string view (length must fit in u16).
		 */
		void put_str(std::string_view s);

		/**
		 * @brief Encodes a Bytes (0x0E) value from a byte span.
		 * @param b Raw byte span (length must fit in u16).
		 */
		void put_bytes(helpers::Span<const std::uint8_t> b);

		/**
		 * @brief Encodes a complete homogeneous array from a span of elements.
		 * @param elements Element span; cannot be called while streaming an array.
		 */
		template <typename T> void put_array(helpers::Span<const T> elements) {
			if (!ok()) {
				return;
			}
			if (streaming_) {
				failed_ = true;
				return;
			}
			if (elements.size() > Type::kMaxVarLength) {
				failed_ = true;
				return;
			}
			const Type type = type_of_v<T>;
			if (!type.is_valid_element()) {
				failed_ = true;
				return;
			}
			out_.u8(Type::array().raw());
			out_.u8(type.raw());
			out_.u16(static_cast<std::uint16_t>(elements.size()));
			for (std::size_t i = 0; i < elements.size() && out_.ok(); ++i) {
				write_scalar_payload_(type, elements[i]);
			}
			if (!out_.ok()) {
				failed_ = true;
			}
		}

		/**
		 * @brief Starts streaming a homogeneous array header of count elements.
		 * @param element_type Scalar element type tag.
		 * @param count Exact number of elements that must be written via put_element/put.
		 */
		void begin_array(Type element_type, std::uint16_t count);

		/**
		 * @brief Appends one element while streaming an array started with begin_array().
		 * @param value Element value matching stream_element_type_.
		 */
		template <typename T> void put_element(T value) {
			if (!ok()) {
				return;
			}
			if (!streaming_) {
				failed_ = true;
				return;
			}
			if (type_of_v<T> != stream_element_type_ || stream_written_ >= stream_expected_) {
				failed_ = true;
				return;
			}
			write_scalar_payload_(stream_element_type_, value);
			if (!out_.ok()) {
				failed_ = true;
				return;
			}
			++stream_written_;
		}

		/** @brief Finishes streaming an array started with begin_array(). */
		void end_array();

	private:
		template <typename T> void write_scalar_payload_(Type type, T value) {
			if constexpr (std::is_same_v<T, bool>) {
				out_.u8(value ? 1u : 0u);
			}
			else if constexpr (std::is_same_v<T, std::uint8_t>) {
				out_.u8(value);
			}
			else if constexpr (std::is_same_v<T, std::int8_t>) {
				out_.u8(static_cast<std::uint8_t>(value));
			}
			else if constexpr (std::is_same_v<T, std::uint16_t>) {
				out_.u16(value);
			}
			else if constexpr (std::is_same_v<T, std::int16_t>) {
				out_.u16(static_cast<std::uint16_t>(value));
			}
			else if constexpr (std::is_same_v<T, std::uint32_t>) {
				out_.u32(value);
			}
			else if constexpr (std::is_same_v<T, std::int32_t>) {
				out_.u32(static_cast<std::uint32_t>(value));
			}
			else if constexpr (std::is_same_v<T, std::uint64_t>) {
				out_.u64(value);
			}
			else if constexpr (std::is_same_v<T, std::int64_t>) {
				out_.u64(static_cast<std::uint64_t>(value));
			}
			else if constexpr (std::is_same_v<T, Half>) {
				out_.u16(value.bits());
			}
			else if constexpr (std::is_same_v<T, float>) {
				std::uint32_t bits = 0;
				std::memcpy(&bits, &value, sizeof(bits));
				out_.u32(bits);
			}
			else if constexpr (std::is_same_v<T, double>) {
				std::uint64_t bits = 0;
				std::memcpy(&bits, &value, sizeof(bits));
				out_.u64(bits);
			}
			else {
				(void) type;
				failed_ = true;
			}
		}

		wire::Writer& out_;
		bool failed_ = false;
		bool streaming_ = false;
		Type stream_element_type_ = Type::void_type();
		std::uint16_t stream_expected_ = 0;
		std::uint16_t stream_written_ = 0;
	};

} // namespace licom::simpleargs

#endif
