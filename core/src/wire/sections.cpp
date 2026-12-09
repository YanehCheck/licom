#include "licom/wire/sections.hpp"

using namespace licom::types;

namespace licom::wire {

	namespace {
		constexpr std::uint8_t kSuiteMask = 0x0Fu;
		constexpr std::uint8_t kAckNackBitMask = 0x01u;
		constexpr std::uint8_t kSolicitationProbeBit = 0x01u;
		constexpr std::uint8_t kAdvUnitBit = 0x01u;
		constexpr std::uint8_t kAdvVerShift = 1u;
		constexpr std::uint8_t kAdvVerMask = 0x07u;
		constexpr std::uint8_t kSubscribeUnsubBit = 0x01u;
		constexpr std::uint8_t kSrvShift = 1u;
		constexpr std::uint8_t kSrvMask = 0x07u;
		constexpr std::uint8_t kTimingUnitBit = 1u << 3;
		constexpr std::uint8_t kTimingTypeMask = 0x07u;
		constexpr std::uint8_t kExtCriticalBit = 0x01u;
		constexpr std::uint8_t kExtVendShift = 1u;
		constexpr std::uint8_t kExtVendMask = 0x07u;
	} // namespace

	Status SecuritySection::decode(Reader& in, SecuritySection& out) {
		if (in.remaining() < SecuritySection::kSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t key_id_raw = 0;
		std::uint32_t crypto_seq_raw = 0;

		// The size check above ensures enough bytes remain.
		(void) in.u8(header_byte);
		(void) in.u8(key_id_raw);
		(void) in.u32(crypto_seq_raw);

		out.suite = SecuritySuite::from_raw(header_byte & kSuiteMask);
		out.key_id = key_id_raw;
		out.crypto_seq = CryptoSequence(crypto_seq_raw);

		return Status::Ok;
	}

	Status SecuritySection::encode(Writer& out) const {
		const std::uint8_t header_byte = static_cast<std::uint8_t>(
			SecuritySection::kSectionTypeBits | (suite.raw() & kSuiteMask));

		out.u8(header_byte);
		out.u8(key_id);
		out.u32(crypto_seq.raw());

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status AckSection::decode(Reader& in, AckSection& out) {
		if (in.remaining() < AckSection::kSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t reason_raw = 0;
		std::uint16_t seq_raw = 0;

		// The size check above ensures enough bytes remain.
		(void) in.u8(header_byte);
		(void) in.u8(reason_raw);
		(void) in.u16(seq_raw);

		out.nack = (header_byte & kAckNackBitMask) != 0;
		out.reason = NackReason(reason_raw);
		out.seq = SequenceNumber(seq_raw);

		return Status::Ok;
	}

	Status AckSection::encode(Writer& out) const {
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(AckSection::kSectionTypeBits | (nack ? kAckNackBitMask : 0u));
		const std::uint8_t encoded_reason = nack ? reason.raw() : 0u;

		out.u8(header_byte);
		out.u8(encoded_reason);
		out.u16(seq.raw());

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status SolicitationSection::decode(Reader& in, SolicitationSection& out) {
		if (in.remaining() < SolicitationSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t length = 0;
		std::uint16_t target_raw = 0;

		// The size check above ensures the 4-byte header is present.
		(void) in.u8(header_byte);
		(void) in.u8(length);
		(void) in.u16(target_raw);

		const bool is_probe = (header_byte & kSolicitationProbeBit) != 0;

		if (!is_probe && length != 0u) {
			return Status::BadValue;
		}
		if (is_probe && length == 0u) {
			return Status::BadValue;
		}

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.probe = is_probe;
		out.target_id = NodeId(target_raw);
		out.payload = payload_span;

		return Status::Ok;
	}

	Status SolicitationSection::encode(Writer& out) const {
		if (!probe && payload.size() != 0u) {
			return Status::BadValue;
		}
		if (probe && (payload.size() == 0u || payload.size() > 0xFFu)) {
			return Status::BadValue;
		}

		const std::uint8_t length = static_cast<std::uint8_t>(payload.size());
		const std::uint8_t header_byte = static_cast<std::uint8_t>(
			SolicitationSection::kSectionTypeBits | (probe ? kSolicitationProbeBit : 0u));

		out.u8(header_byte);
		out.u8(length);
		out.u16(target_id.raw());

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status AdvertisementSection::decode(Reader& in, AdvertisementSection& out) {
		if (in.remaining() < AdvertisementSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t length = 0;
		std::uint16_t ttl_raw = 0;

		// The size check above ensures the 12-byte header is present.
		(void) in.u8(header_byte);
		(void) in.u8(length);
		(void) in.u16(ttl_raw);

		Capabilities decoded_caps{};
		const Status caps_status = Capabilities::decode(in, decoded_caps);
		if (caps_status != Status::Ok) {
			return caps_status;
		}

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.ver = static_cast<std::uint8_t>((header_byte >> kAdvVerShift) & kAdvVerMask);
		out.ttl_in_seconds = (header_byte & kAdvUnitBit) != 0u;
		out.ttl = ttl_raw;
		out.capabilities = decoded_caps;
		out.payload = payload_span;

		return Status::Ok;
	}

	Status AdvertisementSection::encode(Writer& out) const {
		if (payload.size() > 0xFFu) {
			return Status::BadValue;
		}

		const std::uint8_t ver_bits =
			static_cast<std::uint8_t>((ver & kAdvVerMask) << kAdvVerShift);
		const std::uint8_t unit_bit = ttl_in_seconds ? kAdvUnitBit : 0u;
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(AdvertisementSection::kSectionTypeBits | ver_bits | unit_bit);
		const std::uint8_t length = static_cast<std::uint8_t>(payload.size());

		out.u8(header_byte);
		out.u8(length);
		out.u16(ttl);

		const Status caps_status = capabilities.encode(out);
		if (caps_status != Status::Ok) {
			return caps_status;
		}

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status SubscribeSection::decode(Reader& in, SubscribeSection& out) {
		if (in.remaining() < SubscribeSection::kSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint16_t topic_raw = 0;

		(void) in.u8(header_byte);
		(void) in.u16(topic_raw);

		out.unsubscribe = (header_byte & kSubscribeUnsubBit) != 0u;
		out.topic_id = TopicId(topic_raw);

		return Status::Ok;
	}

	Status SubscribeSection::encode(Writer& out) const {
		const std::uint8_t header_byte = static_cast<std::uint8_t>(
			SubscribeSection::kSectionTypeBits | (unsubscribe ? kSubscribeUnsubBit : 0u));

		out.u8(header_byte);
		out.u16(topic_id.raw());

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status PublishSection::decode(Reader& in, PublishSection& out) {
		if (in.remaining() < PublishSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint16_t length = 0;
		std::uint16_t topic_raw = 0;

		(void) in.u8(header_byte);
		(void) in.u16(length);
		(void) in.u16(topic_raw);

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.topic_id = TopicId(topic_raw);
		out.payload = payload_span;

		return Status::Ok;
	}

	Status PublishSection::encode(Writer& out) const {
		if (payload.size() > 0xFFFFu) {
			return Status::BadValue;
		}

		const std::uint16_t length = static_cast<std::uint16_t>(payload.size());

		out.u8(PublishSection::kSectionTypeBits);
		out.u16(length);
		out.u16(topic_id.raw());

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status RequestSection::decode(Reader& in, RequestSection& out) {
		if (in.remaining() < RequestSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t tx_raw = 0;
		std::uint16_t length = 0;
		std::uint16_t endpoint_raw = 0;

		(void) in.u8(header_byte);
		(void) in.u8(tx_raw);
		(void) in.u16(length);
		(void) in.u16(endpoint_raw);

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.srv = static_cast<ApplicationService>((header_byte >> kSrvShift) & kSrvMask);
		out.tx_id = TransactionId(tx_raw);
		out.endpoint_id = EndpointId(endpoint_raw);
		out.payload = payload_span;

		return Status::Ok;
	}

	Status RequestSection::encode(Writer& out) const {
		if (payload.size() > 0xFFFFu) {
			return Status::BadValue;
		}

		const std::uint8_t srv_bits =
			static_cast<std::uint8_t>((static_cast<std::uint8_t>(srv) & kSrvMask) << kSrvShift);
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(RequestSection::kSectionTypeBits | srv_bits);
		const std::uint16_t length = static_cast<std::uint16_t>(payload.size());

		out.u8(header_byte);
		out.u8(tx_id.raw());
		out.u16(length);
		out.u16(endpoint_id.raw());

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status ResponseSection::decode(Reader& in, ResponseSection& out) {
		if (in.remaining() < ResponseSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t tx_raw = 0;
		std::uint16_t length = 0;
		std::uint8_t status_raw = 0;

		(void) in.u8(header_byte);
		(void) in.u8(tx_raw);
		(void) in.u16(length);
		(void) in.u8(status_raw);

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.srv = static_cast<ApplicationService>((header_byte >> kSrvShift) & kSrvMask);
		out.tx_id = TransactionId(tx_raw);
		out.status = ResponseStatus(status_raw);
		out.payload = payload_span;

		return Status::Ok;
	}

	Status ResponseSection::encode(Writer& out) const {
		if (payload.size() > 0xFFFFu) {
			return Status::BadValue;
		}

		const std::uint8_t srv_bits =
			static_cast<std::uint8_t>((static_cast<std::uint8_t>(srv) & kSrvMask) << kSrvShift);
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(ResponseSection::kSectionTypeBits | srv_bits);
		const std::uint16_t length = static_cast<std::uint16_t>(payload.size());

		out.u8(header_byte);
		out.u8(tx_id.raw());
		out.u16(length);
		out.u8(status.raw());

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status TimingSection::decode(Reader& in, TimingSection& out) {
		if (in.remaining() < TimingSection::kSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint32_t time_raw = 0;

		(void) in.u8(header_byte);
		(void) in.u32(time_raw);

		out.time_in_seconds = (header_byte & kTimingUnitBit) != 0u;
		out.ttype = static_cast<TimingType>(header_byte & kTimingTypeMask);
		out.time = time_raw;

		return Status::Ok;
	}

	Status TimingSection::encode(Writer& out) const {
		const std::uint8_t unit_bit = time_in_seconds ? kTimingUnitBit : 0u;
		const std::uint8_t type_bits = static_cast<std::uint8_t>(ttype) & kTimingTypeMask;
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(TimingSection::kSectionTypeBits | unit_bit | type_bits);

		out.u8(header_byte);
		out.u32(time);

		return out.ok() ? Status::Ok : Status::BufferFull;
	}

	Status ExtensionSection::decode(Reader& in, ExtensionSection& out) {
		if (in.remaining() < ExtensionSection::kHeaderSize) {
			return Status::Truncated;
		}

		std::uint8_t header_byte = 0;
		std::uint8_t etype_raw = 0;
		std::uint16_t length = 0;

		(void) in.u8(header_byte);
		(void) in.u8(etype_raw);
		(void) in.u16(length);

		Span<const std::uint8_t> payload_span{};
		const Status bytes_status = in.bytes(static_cast<std::size_t>(length), payload_span);
		if (bytes_status != Status::Ok) {
			return bytes_status;
		}

		out.critical = (header_byte & kExtCriticalBit) != 0u;
		out.vend = static_cast<VendorExtensionSet>((header_byte >> kExtVendShift) & kExtVendMask);
		out.etype = ExtensionType::from_raw(etype_raw);
		out.payload = payload_span;

		return Status::Ok;
	}

	Status ExtensionSection::encode(Writer& out) const {
		if (payload.size() > 0xFFFFu) {
			return Status::BadValue;
		}

		const std::uint8_t vend_bits = static_cast<std::uint8_t>(
			(static_cast<std::uint8_t>(vend) & kExtVendMask) << kExtVendShift);
		const std::uint8_t crit_bit = critical ? kExtCriticalBit : 0u;
		const std::uint8_t header_byte =
			static_cast<std::uint8_t>(ExtensionSection::kSectionTypeBits | vend_bits | crit_bit);
		const std::uint16_t length = static_cast<std::uint16_t>(payload.size());

		out.u8(header_byte);
		out.u8(etype.raw());
		out.u16(length);

		for (std::size_t i = 0; i < payload.size(); ++i) {
			out.u8(payload[i]);
		}

		return out.ok() ? Status::Ok : Status::BufferFull;
	}
} // namespace licom::wire
