#pragma once
#include <cstdint>

namespace licom {
	/**
	 * @brief Status of an operation within the library.
	 * @see See licom::NackReason for wire-level error codes.
	 */
	enum class Status : std::uint8_t {
		Ok,
		Truncated,        // Fewer bytes than the field needs.
		BadLength,        // A length field exceeds the remaining bytes.
		ReservedBits,     // A reserved bit or value is set.
		BadValue,         // Field value out of range.
		BadTag,           // Unknown or reserved type tag.
		BadBool,          // BOOL value is not 0x00 or 0x01.
		TypeMismatch,     // Decoded type does not match expected type.
		UnknownExtensionSection, // Unrecognized extension section ID.
		UnknownSection,   // Unrecognized section ID or field ID.
		TooLarge,          // A value exceeds the maximum of dest allowed.
		BufferFull,       // Output buffer too small.
		NoResources,      // A table or queue is full.
		NotFound,         // A requested resource does not exist.
		Unsupported,      // A feature is not supported.
		Unauthorized,     // A request is not authorized.
		Security,         // tag or replay check failed
		Busy,
		WouldBlock,       // Non-blocking operation would block.
		TransportError,   // A transport-level error occurred.
		AlreadyExists,    // A resource already exists.
	};

    constexpr bool ok(Status s) { return s == Status::Ok; }

}  // namespace licom
