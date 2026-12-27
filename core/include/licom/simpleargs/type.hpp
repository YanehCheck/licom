#pragma once

#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace licom::simpleargs {
	/**
	 * @brief Wire type tag for SimpleArgs values.
	 * @details Wraps the 8-bit on-wire tag with zero runtime overhead.
	 */
	struct Type final {
		enum class Tag : std::uint8_t {
			Void = 0x00,
			Bool = 0x01,
			U8 = 0x02,
			I8 = 0x03,
			U16 = 0x04,
			I16 = 0x05,
			U32 = 0x06,
			I32 = 0x07,
			U64 = 0x08,
			I64 = 0x09,
			F16 = 0x0A,
			F32 = 0x0B,
			F64 = 0x0C,
			Str = 0x0D,
			Bytes = 0x0E,
			Array = 0x0F,
		};

		/** @brief Maximum length or element count for variable-size SimpleArgs values. */
		inline static constexpr std::size_t kMaxVarLength = 0xFFFFu;

		/** @brief Default-constructs as Void (0x00). */
		constexpr Type() = default;

		/** @brief Constructs a Type from a raw wire tag byte. */
		constexpr explicit Type(std::uint8_t tag) : tag_(tag) {}

		/** @brief Constructs a Type from a known Tag enumerator. */
		constexpr explicit Type(Tag tag) : tag_(static_cast<std::uint8_t>(tag)) {}

		/** @brief Creates a Type from a raw wire tag byte. */
		static constexpr Type from_raw(std::uint8_t tag) {
			return Type(tag);
		}

		/** @brief Creates a Type from a known Tag enumerator. */
		static constexpr Type from_tag(Tag tag) {
			return Type(tag);
		}

		static constexpr Type void_type() {
			return from_tag(Tag::Void);
		}
		static constexpr Type bool_type() {
			return from_tag(Tag::Bool);
		}
		static constexpr Type u8() {
			return from_tag(Tag::U8);
		}
		static constexpr Type i8() {
			return from_tag(Tag::I8);
		}
		static constexpr Type u16() {
			return from_tag(Tag::U16);
		}
		static constexpr Type i16() {
			return from_tag(Tag::I16);
		}
		static constexpr Type u32() {
			return from_tag(Tag::U32);
		}
		static constexpr Type i32() {
			return from_tag(Tag::I32);
		}
		static constexpr Type u64() {
			return from_tag(Tag::U64);
		}
		static constexpr Type i64() {
			return from_tag(Tag::I64);
		}
		static constexpr Type f16() {
			return from_tag(Tag::F16);
		}
		static constexpr Type f32() {
			return from_tag(Tag::F32);
		}
		static constexpr Type f64() {
			return from_tag(Tag::F64);
		}
		static constexpr Type str() {
			return from_tag(Tag::Str);
		}
		static constexpr Type bytes() {
			return from_tag(Tag::Bytes);
		}
		static constexpr Type array() {
			return from_tag(Tag::Array);
		}

		/** @brief Returns the raw 8-bit wire tag. */
		constexpr std::uint8_t raw() const {
			return tag_;
		}

		/** @brief Returns true if the tag is in the defined range [0x00..0x0F]. */
		constexpr bool is_known() const {
			return tag_ <= static_cast<std::uint8_t>(Tag::Array);
		}

		/** @brief Returns true if the tag is valid as an Array element type [0x01..0x0C]. */
		constexpr bool is_valid_element() const {
			return tag_ >= static_cast<std::uint8_t>(Tag::Bool) &&
			       tag_ <= static_cast<std::uint8_t>(Tag::F64);
		}

		/**
		 * @brief Returns fixed value byte count for scalar types, or 0 for Void/variable/array.
		 */
		constexpr std::size_t fixed_size() const {
			switch (static_cast<Tag>(tag_)) {
				case Tag::Bool:
				case Tag::U8:
				case Tag::I8:
					return 1;
				case Tag::U16:
				case Tag::I16:
				case Tag::F16:
					return 2;
				case Tag::U32:
				case Tag::I32:
				case Tag::F32:
					return 4;
				case Tag::U64:
				case Tag::I64:
				case Tag::F64:
					return 8;
				case Tag::Void:
				case Tag::Str:
				case Tag::Bytes:
				case Tag::Array:
				default:
					return 0;
			}
		}

		friend constexpr bool operator==(Type lhs, Type rhs) {
			return lhs.tag_ == rhs.tag_;
		}

		friend constexpr bool operator!=(Type lhs, Type rhs) {
			return lhs.tag_ != rhs.tag_;
		}

		friend constexpr bool operator==(Type lhs, Tag rhs) {
			return lhs.tag_ == static_cast<std::uint8_t>(rhs);
		}

		friend constexpr bool operator==(Tag lhs, Type rhs) {
			return static_cast<std::uint8_t>(lhs) == rhs.tag_;
		}

		friend constexpr bool operator!=(Type lhs, Tag rhs) {
			return lhs.tag_ != static_cast<std::uint8_t>(rhs);
		}

		friend constexpr bool operator!=(Tag lhs, Type rhs) {
			return static_cast<std::uint8_t>(lhs) != rhs.tag_;
		}

	private:
		std::uint8_t tag_ = static_cast<std::uint8_t>(Tag::Void);
	};

	static_assert(std::is_trivially_copyable_v<Type>);
	static_assert(std::is_standard_layout_v<Type>);
	static_assert(sizeof(Type) == sizeof(std::uint8_t));

	/**
	 * @brief IEEE 754 binary16 (half-precision) storage wrapper.
	 * @details Holds raw 16-bit representation without implicit float conversion.
	 */
	struct Half final {
		/** @brief Default-constructs to +0.0 bits (0x0000). */
		constexpr Half() = default;

		/** @brief Constructs Half from raw IEEE 754 binary16 bits. */
		constexpr explicit Half(std::uint16_t raw_bits) : bits_(raw_bits) {}

		/** @brief Creates Half from raw IEEE 754 binary16 bits. */
		static constexpr Half from_bits(std::uint16_t raw_bits) {
			return Half(raw_bits);
		}

		/** @brief Converts an IEEE 754 single-precision float to Half. */
		static Half from_float(float value);

		/** @brief Converts this Half to an IEEE 754 single-precision float. */
		float to_float() const;

		/** @brief Returns raw IEEE 754 binary16 bits. */
		constexpr std::uint16_t bits() const {
			return bits_;
		}

		friend constexpr bool operator==(Half lhs, Half rhs) {
			return lhs.bits_ == rhs.bits_;
		}

		friend constexpr bool operator!=(Half lhs, Half rhs) {
			return lhs.bits_ != rhs.bits_;
		}

	private:
		std::uint16_t bits_ = 0;
	};

	static_assert(std::is_trivially_copyable_v<Half>);
	static_assert(std::is_standard_layout_v<Half>);
	static_assert(sizeof(Half) == sizeof(std::uint16_t));

	template <typename T, typename = void> struct TypeOf;

	template <> struct TypeOf<bool> {
		inline static constexpr Type value = Type::bool_type();
	};
	template <> struct TypeOf<std::uint8_t> {
		inline static constexpr Type value = Type::u8();
	};
	template <> struct TypeOf<std::int8_t> {
		inline static constexpr Type value = Type::i8();
	};
	template <> struct TypeOf<std::uint16_t> {
		inline static constexpr Type value = Type::u16();
	};
	template <> struct TypeOf<std::int16_t> {
		inline static constexpr Type value = Type::i16();
	};
	template <> struct TypeOf<std::uint32_t> {
		inline static constexpr Type value = Type::u32();
	};
	template <> struct TypeOf<std::int32_t> {
		inline static constexpr Type value = Type::i32();
	};
	template <> struct TypeOf<std::uint64_t> {
		inline static constexpr Type value = Type::u64();
	};
	template <> struct TypeOf<std::int64_t> {
		inline static constexpr Type value = Type::i64();
	};
	template <> struct TypeOf<Half> {
		inline static constexpr Type value = Type::f16();
	};
	template <> struct TypeOf<float> {
		inline static constexpr Type value = Type::f32();
	};
	template <> struct TypeOf<double> {
		inline static constexpr Type value = Type::f64();
	};

	template <typename T>
	inline constexpr Type type_of_v = TypeOf<std::remove_cv_t<std::remove_reference_t<T>>>::value;

} // namespace licom::simpleargs

#endif
