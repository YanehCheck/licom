#pragma once
#include <cstdint>
#include <cstring>
#include "licom/platform.hpp"

namespace licom::helpers {
	inline constexpr bool kHostIsLittleEndian = LICOM_LITTLE_ENDIAN;

	constexpr std::uint16_t byte_swap(std::uint16_t v) {
		return static_cast<std::uint16_t>((v >> 8) | (v << 8));
	}

	constexpr std::uint32_t byte_swap(std::uint32_t v) {
		return (v >> 24) | ((v >> 8) & 0x0000FF00u) | ((v << 8) & 0x00FF0000u) | (v << 24);
	}

	constexpr std::uint64_t byte_swap(std::uint64_t v) {
		return ((v & 0x00000000000000FFULL) << 56) | ((v & 0x000000000000FF00ULL) << 40) |
		       ((v & 0x0000000000FF0000ULL) << 24) | ((v & 0x00000000FF000000ULL) << 8) |
		       ((v & 0x000000FF00000000ULL) >> 8) | ((v & 0x0000FF0000000000ULL) >> 24) |
		       ((v & 0x00FF000000000000ULL) >> 40) | ((v & 0xFF00000000000000ULL) >> 56);
	}

	inline std::uint16_t load_le16(const std::uint8_t* p) {
		std::uint16_t v;
		std::memcpy(&v, p, sizeof v);
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		return v;
	}

	inline std::uint32_t load_le32(const std::uint8_t* p) {
		std::uint32_t v;
		std::memcpy(&v, p, sizeof v);
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		return v;
	}

	inline std::uint64_t load_le64(const std::uint8_t* p) {
		std::uint64_t v;
		std::memcpy(&v, p, sizeof v);
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		return v;
	}

	inline void store_le16(std::uint8_t* p, std::uint16_t v) {
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		std::memcpy(p, &v, sizeof v);
	}

	inline void store_le32(std::uint8_t* p, std::uint32_t v) {
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		std::memcpy(p, &v, sizeof v);
	}

	inline void store_le64(std::uint8_t* p, std::uint64_t v) {
		if constexpr (!kHostIsLittleEndian)
			v = byte_swap(v);
		std::memcpy(p, &v, sizeof v);
	}

} // namespace licom::helpers
