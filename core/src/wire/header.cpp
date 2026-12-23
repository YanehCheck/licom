#include "licom/wire/header.hpp"

using namespace licom::types;

namespace licom::wire {

	namespace {
		constexpr std::uint8_t kAckBit = 0x08;
	} // namespace

	Status CommonHeader::decode(Reader& in, CommonHeader& out) {
		if (in.remaining() < CommonHeader::kSize) {
			return Status::Truncated;
		}

		std::uint16_t destination_raw = 0;
		std::uint16_t sender_raw = 0;
		std::uint16_t sequence_raw = 0;
		std::uint8_t epoch_raw = 0;
		std::uint8_t flags = 0;

		// The size check above guarantees enough bytes remain.
		(void) in.u16(destination_raw);
		(void) in.u16(sender_raw);
		(void) in.u16(sequence_raw);
		(void) in.u8(epoch_raw);
		(void) in.u8(flags);

		out.destination = NodeId(destination_raw);
		out.sender = NodeId(sender_raw);
		out.sequence = SequenceNumber(sequence_raw);
		out.epoch = RestartEpoch(epoch_raw);
		out.ack_requested = (flags & kAckBit) != 0;
		out.priority = Priority::from_bits(flags);

		return Status::Ok;
	}

	Status CommonHeader::encode(Writer& out) const {
		out.u16(destination.raw());
		out.u16(sender.raw());
		out.u16(sequence.raw());
		out.u8(epoch.raw());
		out.u8(static_cast<std::uint8_t>((ack_requested ? kAckBit : 0u) | priority.bits()));
		return out.ok() ? Status::Ok : Status::BufferFull;
	}

} // namespace licom::wire
