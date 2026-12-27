#pragma once

#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <type_traits>

#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/value.hpp"
#include "licom/helpers/span.hpp"
#include "licom/status.hpp"

namespace licom::simpleargs {

	/**
	 * @brief Single-pass reader for SimpleArgs payloads (Section 5).
	 * @details Views over strings, byte spans, and arrays borrow from payload and
	 * remain valid only while the underlying buffer is alive and unmodified.
	 */
	class ArgsReader final {
	public:
		/** @brief Constructs a reader over an encoded SimpleArgs payload span. */
		explicit ArgsReader(helpers::Span<const std::uint8_t> payload) : payload_(payload) {}

		/** @brief Returns true when all payload bytes have been consumed. */
		constexpr bool at_end() const {
			return position_ == payload_.size();
		}

		/** @brief Returns remaining unconsumed byte count in payload. */
		constexpr std::size_t remaining() const {
			return payload_.size() - position_;
		}

		/**
		 * @brief Peeks the next value's wire Type without advancing position_.
		 * @param out Receives the next Type on success.
		 * @return Status::Ok on success, or a decode/bounds error status.
		 */
		[[nodiscard]] Status peek_type(Type& out) const;

		/**
		 * @brief Reads and advances past the next value into a generic Value view.
		 * @param out Receives decoded value metadata/view; unspecified on failure.
		 * @return Status::Ok on success, or an error status on malformed/truncated data.
		 */
		[[nodiscard]] Status next(Value& out);

		/**
		 * @brief Advances past the next value while validating its structure.
		 * @return Status::Ok on success, or an error status on malformed/truncated data.
		 */
		[[nodiscard]] Status skip();

		/**
		 * @brief Consumes a single Void (0x00) value.
		 * @return Status::Ok on success, Status::TypeMismatch on wrong type, or error status.
		 */
		[[nodiscard]] Status read_void();

		/**
		 * @brief Reads a scalar or Half value matching T's SimpleArgs type.
		 * @param out Receives the decoded value on success; untouched on failure.
		 * @return Status::Ok on success, Status::TypeMismatch on wrong type, or error status.
		 */
		template <typename T> [[nodiscard]] Status read(T& out) {
			Value value;
			Status s = read_typed_value_(type_of_v<T>, value);
			if (s != Status::Ok) {
				return s;
			}
			if constexpr (std::is_same_v<T, bool>) {
				out = value.as_bool();
			}
			else if constexpr (std::is_same_v<T, std::uint8_t>) {
				out = static_cast<std::uint8_t>(value.bits);
			}
			else if constexpr (std::is_same_v<T, std::int8_t>) {
				out = static_cast<std::int8_t>(value.bits & 0xFFu);
			}
			else if constexpr (std::is_same_v<T, std::uint16_t>) {
				out = static_cast<std::uint16_t>(value.bits);
			}
			else if constexpr (std::is_same_v<T, std::int16_t>) {
				out = static_cast<std::int16_t>(value.bits & 0xFFFFu);
			}
			else if constexpr (std::is_same_v<T, std::uint32_t>) {
				out = static_cast<std::uint32_t>(value.bits);
			}
			else if constexpr (std::is_same_v<T, std::int32_t>) {
				out = static_cast<std::int32_t>(value.bits & 0xFFFFFFFFu);
			}
			else if constexpr (std::is_same_v<T, std::uint64_t>) {
				out = value.bits;
			}
			else if constexpr (std::is_same_v<T, std::int64_t>) {
				out = static_cast<std::int64_t>(value.bits);
			}
			else if constexpr (std::is_same_v<T, Half>) {
				out = Half::from_bits(static_cast<std::uint16_t>(value.bits));
			}
			else if constexpr (std::is_same_v<T, float>) {
				std::uint32_t bits = static_cast<std::uint32_t>(value.bits);
				std::memcpy(&out, &bits, sizeof(out));
			}
			else if constexpr (std::is_same_v<T, double>) {
				std::uint64_t bits = value.bits;
				std::memcpy(&out, &bits, sizeof(out));
			}
			return Status::Ok;
		}

		/**
		 * @brief Reads a Str (0x0D) value as a view into payload.
		 * @param out Receives string_view over payload bytes on success.
		 */
		[[nodiscard]] Status read_str(std::string_view& out);

		/**
		 * @brief Reads a Bytes (0x0E) value as a byte span view into payload.
		 * @param out Receives byte span over payload bytes on success.
		 */
		[[nodiscard]] Status read_bytes(helpers::Span<const std::uint8_t>& out);

		/**
		 * @brief Reads an Array (0x0F) value as an ArrayView into payload.
		 * @param out Receives ArrayView over payload bytes on success.
		 */
		[[nodiscard]] Status read_array(ArrayView& out);

		 /**
		 * @brief Validates an entire SimpleArgs payload in a single pass before dispatch.
		 * @param payload Encoded SimpleArgs byte buffer.
		 * @param values Optional output counter for top-level values decoded.
		 * @return Status::Ok if valid, or a structural/value error status.
		 */
		[[nodiscard]] static Status validate(helpers::Span<const std::uint8_t> payload,
		                                     std::size_t* values = nullptr);

	private:
		[[nodiscard]] Status parse_one_(std::size_t start, std::size_t& end, Value* out) const;
		[[nodiscard]] Status read_typed_value_(Type expected, Value& out);

		helpers::Span<const std::uint8_t> payload_;
		std::size_t position_ = 0;
	};

	/**
	 * @brief Checks whether text is well-formed UTF-8.
	 * @param text String view to check.
	 * @return True if valid UTF-8, false otherwise.
	 */
	[[nodiscard]] bool is_valid_utf8(std::string_view text);

} // namespace licom::simpleargs

#endif
