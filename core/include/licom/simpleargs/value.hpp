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
#include "licom/status.hpp"
#include "licom/helpers/endian.hpp"

namespace licom::simpleargs {

	/**
	 * @brief Non-owning view over an encoded SimpleArgs array payload (Section 5).
	 * @details Valid only while the underlying receive buffer remains unmutated.
	 */
	class ArrayView final {
	public:
		/** @brief Constructs an empty array view. */
		constexpr ArrayView() = default;

		/**
		 * @brief Constructs an array view over raw element bytes.
		 * @param element_type Element type tag (must be a valid scalar element type).
		 * @param size Number of elements in the array.
		 * @param raw Byte span covering size * element_type.fixed_size() bytes.
		 */
		constexpr ArrayView(Type element_type, std::uint16_t size,
		                    helpers::Span<const std::uint8_t> raw)
			: element_type_(element_type), size_(size), raw_(raw) {}

		/** @brief Returns the array element type. */
		constexpr Type element_type() const {
			return element_type_;
		}

		/** @brief Returns the number of elements in the array. */
		constexpr std::uint16_t size() const {
			return size_;
		}

		/** @brief Returns the underlying raw element byte span. */
		constexpr helpers::Span<const std::uint8_t> raw() const {
			return raw_;
		}

		/**
		 * @brief Reads element at index i into out with type and bounds checks.
		 * @param i Zero-based element index.
		 * @param out Output value written on success; untouched on error.
		 * @return Status::Ok on success, Status::TypeMismatch or Status::BadValue on error.
		 */
		template <typename T> [[nodiscard]] Status get(std::uint16_t i, T& out) const {
			if (type_of_v<T> != element_type_) {
				return Status::TypeMismatch;
			}
			if (i >= size_) {
				return Status::BadValue;
			}
			const std::size_t width = element_type_.fixed_size();
			const std::uint8_t* p = raw_.data() + static_cast<std::size_t>(i) * width;
			if constexpr (std::is_same_v<T, bool>) {
				if (*p > 1) {
					return Status::BadBool;
				}
				out = *p != 0;
				return Status::Ok;
			}
			else if constexpr (std::is_same_v<T, std::uint8_t>) {
				out = *p;
			}
			else if constexpr (std::is_same_v<T, std::int8_t>) {
				out = static_cast<std::int8_t>(*p);
			}
			else if constexpr (std::is_same_v<T, std::uint16_t>) {
				out = helpers::load_le16(p);
			}
			else if constexpr (std::is_same_v<T, std::int16_t>) {
				out = static_cast<std::int16_t>(helpers::load_le16(p));
			}
			else if constexpr (std::is_same_v<T, std::uint32_t>) {
				out = helpers::load_le32(p);
			}
			else if constexpr (std::is_same_v<T, std::int32_t>) {
				out = static_cast<std::int32_t>(helpers::load_le32(p));
			}
			else if constexpr (std::is_same_v<T, std::uint64_t>) {
				out = helpers::load_le64(p);
			}
			else if constexpr (std::is_same_v<T, std::int64_t>) {
				out = static_cast<std::int64_t>(helpers::load_le64(p));
			}
			else if constexpr (std::is_same_v<T, Half>) {
				out = Half::from_bits(helpers::load_le16(p));
			}
			else if constexpr (std::is_same_v<T, float>) {
				std::uint32_t bits = helpers::load_le32(p);
				std::memcpy(&out, &bits, sizeof(out));
			}
			else if constexpr (std::is_same_v<T, double>) {
				std::uint64_t bits = helpers::load_le64(p);
				std::memcpy(&out, &bits, sizeof(out));
			}
			return Status::Ok;
		}

		/**
		 * @brief Copies all array elements into out if types match and out has capacity.
		 * @param out Destination span of at least size() elements.
		 * @return Status::Ok on success, or an error status without full copy on failure.
		 */
		template <typename T> [[nodiscard]] Status copy_to(helpers::Span<T> out) const {
			if (type_of_v<T> != element_type_) {
				return Status::TypeMismatch;
			}
			if (out.size() < size_) {
				return Status::BufferFull;
			}
			for (std::uint16_t i = 0; i < size_; ++i) {
				Status s = get(i, out[static_cast<std::size_t>(i)]);
				if (s != Status::Ok) {
					return s;
				}
			}
			return Status::Ok;
		}

	private:
		Type element_type_ = Type::void_type();
		std::uint16_t size_ = 0;
		helpers::Span<const std::uint8_t> raw_;
	};

	/**
	 * @brief Decoded SimpleArgs value view.
	 * @details Holds raw bits or a non-owning span/ArrayView into the payload buffer.
	 */
	struct Value final {
		Type type = Type::void_type();
		std::uint64_t bits = 0;
		helpers::Span<const std::uint8_t> bytes;
		ArrayView array;

		/** @brief Interprets stored bits as a boolean flag. */
		constexpr bool as_bool() const {
			return (bits & 1u) != 0;
		}

		/** @brief Interprets stored bits as a signed 64-bit integer with sign extension. */
		std::int64_t as_i64() const {
			switch (static_cast<Type::Tag>(type.raw())) {
				case Type::Tag::I8:
					return static_cast<std::int8_t>(bits & 0xFFu);
				case Type::Tag::I16:
					return static_cast<std::int16_t>(bits & 0xFFFFu);
				case Type::Tag::I32:
					return static_cast<std::int32_t>(bits & 0xFFFFFFFFu);
				case Type::Tag::I64:
					return static_cast<std::int64_t>(bits);
				default:
					return static_cast<std::int64_t>(bits);
			}
		}

		/** @brief Returns stored raw bits as an unsigned 64-bit integer. */
		constexpr std::uint64_t as_u64() const {
			return bits;
		}

		/** @brief Converts F16/F32/F64 value representation to float. */
		float as_f32() const {
			if (type == Type::Tag::F16) {
				return Half::from_bits(static_cast<std::uint16_t>(bits)).to_float();
			}
			if (type == Type::Tag::F32) {
				float out = 0.0f;
				std::uint32_t fbits = static_cast<std::uint32_t>(bits);
				std::memcpy(&out, &fbits, sizeof(out));
				return out;
			}
			return static_cast<float>(as_f64());
		}

		/** @brief Converts F16/F32/F64 value representation to double. */
		double as_f64() const {
			if (type == Type::Tag::F64) {
				double out = 0.0;
				std::memcpy(&out, &bits, sizeof(out));
				return out;
			}
			if (type == Type::Tag::F32) {
				return static_cast<double>(as_f32());
			}
			if (type == Type::Tag::F16) {
				return static_cast<double>(
					Half::from_bits(static_cast<std::uint16_t>(bits)).to_float());
			}
			return 0.0;
		}

		/** @brief Views bytes as a string_view; lifetime matches the underlying payload buffer. */
		std::string_view as_str() const {
			return std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
		}
	};

	static_assert(std::is_trivially_copyable<Value>::value, "Value must be trivially copyable");

} // namespace licom::simpleargs

#endif
