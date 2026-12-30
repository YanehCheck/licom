#include "licom/types/capabilities.hpp"

using namespace licom::wire;

namespace licom::types {

	namespace {
		constexpr std::uint32_t kPlvlMask = 0x03u;
		constexpr std::uint32_t kNtypeShift = 2u;
		constexpr std::uint32_t kNtypeMask = 0x0Fu;
		constexpr std::uint32_t kSreqShift = 6u;
		constexpr std::uint32_t kSreqMask = 0x03u;
		constexpr std::uint32_t kSprefShift = 8u;
		constexpr std::uint32_t kSprefMask = 0x0Fu;
		constexpr std::uint32_t kVolatileBit = 1u << 15;
		constexpr std::uint32_t kSuiteMaskShift = 16u;
		constexpr std::uint32_t kSuiteMask16 = 0xFFFFu;

		constexpr std::uint32_t kMaxRxMask = 0xFFFFu;
		constexpr std::uint32_t kServicesShift = 24u;
		constexpr std::uint32_t kServicesMask = 0xFFu;
	} // namespace

	Status Capabilities::decode(Reader& in, Capabilities& out) {
		if (in.remaining() < Capabilities::kSize) {
			return Status::Truncated;
		}

		std::uint32_t word0 = 0;
		std::uint32_t word1 = 0;

		// The size check above ensures both 32-bit words are available.
		(void) in.u32(word0);
		(void) in.u32(word1);

		out.plvl = static_cast<std::uint8_t>(word0 & kPlvlMask);
		out.ntype = static_cast<NodeType>((word0 >> kNtypeShift) & kNtypeMask);
		out.sreq = static_cast<SecurityPolicy>(
			static_cast<std::uint8_t>((word0 >> kSreqShift) & kSreqMask));
		out.spref =
			SecuritySuite::from_raw(static_cast<std::uint8_t>((word0 >> kSprefShift) & kSprefMask));
		out.volatile_only = (word0 & kVolatileBit) != 0u;
		out.suite_mask = static_cast<std::uint16_t>((word0 >> kSuiteMaskShift) & kSuiteMask16);

		// Normalize max_rx to 0 (no explicit limit) if below minimum message size, otherwise use the raw value.
		const std::uint16_t raw_max_rx = static_cast<std::uint16_t>(word1 & kMaxRxMask);
		out.max_rx = (raw_max_rx < static_cast<std::uint16_t>(config::kMinMessageSize))
		                 ? static_cast<std::uint16_t>(0)
		                 : raw_max_rx;
		out.services = static_cast<Service>(
			static_cast<std::uint8_t>((word1 >> kServicesShift) & kServicesMask));

		return Status::Ok;
	}

	Status Capabilities::encode(Writer& out) const {
		const std::uint32_t plvl_bits = static_cast<std::uint32_t>(plvl) & kPlvlMask;
		const std::uint32_t ntype_bits = (static_cast<std::uint32_t>(ntype) & kNtypeMask)
		                                 << kNtypeShift;
		const std::uint32_t sreq_bits =
			(static_cast<std::uint32_t>(static_cast<std::uint8_t>(sreq)) & kSreqMask) << kSreqShift;
		const std::uint32_t spref_bits = (static_cast<std::uint32_t>(spref.raw()) & kSprefMask)
		                                 << kSprefShift;
		const std::uint32_t volatile_bit = volatile_only ? kVolatileBit : 0u;
		const std::uint32_t suites_bits = (static_cast<std::uint32_t>(suite_mask) & kSuiteMask16)
		                                  << kSuiteMaskShift;

		const std::uint32_t word0 =
			plvl_bits | ntype_bits | sreq_bits | spref_bits | volatile_bit | suites_bits;

		const std::uint32_t word1 =
			static_cast<std::uint32_t>(max_rx) |
			((static_cast<std::uint32_t>(static_cast<std::uint8_t>(services)) & kServicesMask)
		     << kServicesShift);

		out.u32(word0);
		out.u32(word1);

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

} // namespace licom::types
