#pragma once
#include <cstdint>

namespace licom {
	/**
	 * @brief Status of an operation within the library.
	 * @see licom::types::NackReason for wire-level error codes.
	 */
	enum class Status : std::uint8_t {
		Ok,                      ///< Operation succeeded.
		Truncated,               ///< Fewer bytes than required by the field.
		BadLength,               ///< A length field exceeds the remaining bytes.
		ReservedBits,            ///< A reserved bit or value is set.
		BadValue,                ///< Field or argument value is out of range.
		BadTag,                  ///< Unknown or reserved type tag.
		BadBool,                 ///< Boolean value is neither 0x00 nor 0x01.
		TypeMismatch,            ///< Decoded type does not match the expected type.
		UnknownExtensionSection, ///< Unrecognized extension section ID.
		UnknownSection,          ///< Unrecognized section ID or field ID.
		TooLarge,                ///< Value exceeds the maximum allowed by the destination.
		BufferFull,              ///< Output buffer is too small.
		NoResources,             ///< A static table or queue is full.
		NotFound,                ///< Requested resource does not exist.
		Unsupported,             ///< Feature or operation is not supported.
		Unauthorized,            ///< Request is not authorized.
		Security,                ///< Authentication tag or anti-replay check failed.
		Busy,                    ///< Resource or node is currently busy.
		WouldBlock,              ///< Non-blocking operation would block.
		TransportError,          ///< A transport-level error occurred.
		AlreadyExists,           ///< Resource already exists.
	};

    [[nodiscard]] constexpr bool ok(Status s) noexcept {
		return s == Status::Ok;
	}

}  // namespace licom
