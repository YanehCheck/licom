#include "licom/wire/message.hpp"

namespace licom::wire {

	namespace {
		constexpr std::uint8_t kSectionTypeShift = 4u;
		constexpr std::uint8_t kSectionTypeMask = 0x0Fu;
	} // namespace

	Status MessageView::parse(helpers::Span<const std::uint8_t> datagram, MessageView& out,
	                          std::size_t tag_len_bytes) {
		if (datagram.size() < CommonHeader::kSize) {
			return Status::Truncated;
		}

		Reader reader(datagram);
		CommonHeader hdr{};
		const Status hdr_status = CommonHeader::decode(reader, hdr);
		if (hdr_status != Status::Ok) {
			return hdr_status;
		}

		MessageView view{};
		view.header = hdr;

		// Check whether the first section is SECURITY (stype 0x0, Section 4.4.3).
		if (reader.remaining() > 0u) {
			const std::uint8_t first_byte = datagram[CommonHeader::kSize];
			const auto stype =
				static_cast<std::uint8_t>((first_byte >> kSectionTypeShift) & kSectionTypeMask);

			if (stype == static_cast<std::uint8_t>(SectionType::Security)) {
				SecuritySection sec{};
				const Status sec_status = SecuritySection::decode(reader, sec);
				if (sec_status != Status::Ok) {
					return sec_status;
				}

				if (reader.remaining() < tag_len_bytes) {
					return Status::Truncated;
				}

				const std::size_t header_and_sec_size =
					CommonHeader::kSize + SecuritySection::kSize;
				const std::size_t sections_size = reader.remaining() - tag_len_bytes;

				view.has_security = true;
				view.security = sec;
				view.aad = datagram.subspan(0, header_and_sec_size);
				view.sections = datagram.subspan(header_and_sec_size, sections_size);
				view.tag = datagram.subspan(header_and_sec_size + sections_size, tag_len_bytes);

				out = view;
				return Status::Ok;
			}
		}

		view.has_security = false;
		view.aad = datagram.subspan(0, CommonHeader::kSize);
		view.sections = datagram.subspan(CommonHeader::kSize, reader.remaining());
		view.tag = helpers::Span<const std::uint8_t>{};

		out = view;
		return Status::Ok;
	}

	Status MessageView::parse_with_suite_tag(helpers::Span<const std::uint8_t> datagram,
	                                         MessageView& out) {
		if (datagram.size() < CommonHeader::kSize) {
			return Status::Truncated;
		}

		Reader reader(datagram);
		CommonHeader hdr{};
		const Status hdr_status = CommonHeader::decode(reader, hdr);
		if (hdr_status != Status::Ok) {
			return hdr_status;
		}

		MessageView view{};
		view.header = hdr;

		if (reader.remaining() > 0u) {
			const std::uint8_t first_byte = datagram[CommonHeader::kSize];
			const auto stype =
				static_cast<std::uint8_t>((first_byte >> kSectionTypeShift) & kSectionTypeMask);

			if (stype == static_cast<std::uint8_t>(SectionType::Security)) {
				SecuritySection sec{};
				const Status sec_status = SecuritySection::decode(reader, sec);
				if (sec_status != Status::Ok) {
					return sec_status;
				}
				if (!sec.suite.is_known()) {
					return Status::BadValue;
				}

				const std::size_t tag_len = sec.suite.tag_length();
				if (reader.remaining() < tag_len) {
					return Status::Truncated;
				}

				const std::size_t header_and_sec_size =
					CommonHeader::kSize + SecuritySection::kSize;
				const std::size_t sections_size = reader.remaining() - tag_len;

				view.has_security = true;
				view.security = sec;
				view.aad = datagram.subspan(0, header_and_sec_size);
				view.sections = datagram.subspan(header_and_sec_size, sections_size);
				view.tag = datagram.subspan(header_and_sec_size + sections_size, tag_len);

				out = view;
				return Status::Ok;
			}
		}

		view.has_security = false;
		view.aad = datagram.subspan(0, CommonHeader::kSize);
		view.sections = datagram.subspan(CommonHeader::kSize, reader.remaining());
		view.tag = helpers::Span<const std::uint8_t>{};

		out = view;
		return Status::Ok;
	}

	Status SectionIterator::next(ParsedSection& out) {
		if (reader_.remaining() == 0u) {
			return Status::Truncated;
		}

		// Peek section type without consuming the byte.
		std::uint8_t first_byte = 0;
		const Status peek_status = reader_.peek_u8(first_byte);
		if (peek_status != Status::Ok) {
			return peek_status;
		}

		const auto stype_raw =
			static_cast<std::uint8_t>((first_byte >> kSectionTypeShift) & kSectionTypeMask);
		const auto stype = static_cast<SectionType>(stype_raw);

		out = ParsedSection{};
		out.type = stype;

		switch (stype) {
			case SectionType::Ack:
				return AckSection::decode(reader_, out.data.ack);
			case SectionType::Solicitation:
				return SolicitationSection::decode(reader_, out.data.solicitation);
			case SectionType::Advertisement:
				return AdvertisementSection::decode(reader_, out.data.advertisement);
			case SectionType::Subscribe:
				return SubscribeSection::decode(reader_, out.data.subscribe);
			case SectionType::Publish:
				return PublishSection::decode(reader_, out.data.publish);
			case SectionType::Request:
				return RequestSection::decode(reader_, out.data.request);
			case SectionType::Response:
				return ResponseSection::decode(reader_, out.data.response);
			case SectionType::Timing:
				return TimingSection::decode(reader_, out.data.timing);
			case SectionType::Extension:
				return ExtensionSection::decode(reader_, out.data.extension);
			case SectionType::Security:
				// SECURITY is only allowed once, at the very start of the message (Section 4.4.3).
				return Status::UnknownSection;
			default:
				// Reserved section types 0x9..0xE (Appendix C.1).
				return Status::UnknownSection;
		}
	}
} // namespace licom::wire
