#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "licom/helpers/span.hpp"
#include "licom/status.hpp"
#include "licom/wire/header.hpp"
#include "licom/wire/reader.hpp"
#include "licom/wire/sections.hpp"
#include "licom/wire/writer.hpp"

namespace licom::wire {

	/** @brief Section type identifiers. */
	enum class SectionType : std::uint8_t {
		Security = 0x0u,
		Ack = 0x1u,
		Solicitation = 0x2u,
		Advertisement = 0x3u,
		Subscribe = 0x4u,
		Publish = 0x5u,
		Request = 0x6u,
		Response = 0x7u,
		Timing = 0x8u,
		// 0x9 - 0xE are reserved; a message containing one is dropped.
		Extension = 0xFu
	};

	/** @brief Tagged union-free view of a single decoded section. */
	struct ParsedSection {
		SectionType type = SectionType::Extension;

		union Data {
			AckSection ack;
			SolicitationSection solicitation;
			AdvertisementSection advertisement;
			SubscribeSection subscribe;
			PublishSection publish;
			RequestSection request;
			ResponseSection response;
			TimingSection timing;
			ExtensionSection extension;
		} data{};

		/** @brief Helper accessors that return nullptr if @ref type does not match. */
		[[nodiscard]] const AckSection* as_ack() const {
			return type == SectionType::Ack ? &data.ack : nullptr;
		}
		[[nodiscard]] const SolicitationSection* as_solicitation() const {
			return type == SectionType::Solicitation ? &data.solicitation : nullptr;
		}
		[[nodiscard]] const AdvertisementSection* as_advertisement() const {
			return type == SectionType::Advertisement ? &data.advertisement : nullptr;
		}
		[[nodiscard]] const SubscribeSection* as_subscribe() const {
			return type == SectionType::Subscribe ? &data.subscribe : nullptr;
		}
		[[nodiscard]] const PublishSection* as_publish() const {
			return type == SectionType::Publish ? &data.publish : nullptr;
		}
		[[nodiscard]] const RequestSection* as_request() const {
			return type == SectionType::Request ? &data.request : nullptr;
		}
		[[nodiscard]] const ResponseSection* as_response() const {
			return type == SectionType::Response ? &data.response : nullptr;
		}
		[[nodiscard]] const TimingSection* as_timing() const {
			return type == SectionType::Timing ? &data.timing : nullptr;
		}
		[[nodiscard]] const ExtensionSection* as_extension() const {
			return type == SectionType::Extension ? &data.extension : nullptr;
		}
	};

	/**
	 * @brief Non-owning, zero-copy view of a LICOM message datagram (Section 4.4.1).
	 *
	 * @details All spans point into the backing datagram buffer and remain valid only until that
	 * buffer is reused or freed.
	 */
	struct MessageView {
		CommonHeader header{};

		bool has_security = false;
		SecuritySection security{};

		/** @brief Raw 14-byte AAD prefix (CommonHeader + SecuritySection) when has_security is
		 * true, else 8-byte header. */
		helpers::Span<const std::uint8_t> aad{};

		/** @brief Contiguous bytes of all sections following the header (and optional SECURITY
		 * section), excluding the tag. */
		helpers::Span<const std::uint8_t> sections{};

		/** @brief Trailing authentication tag (empty when has_security is false). */
		helpers::Span<const std::uint8_t> tag{};

		/**
		 * @brief Parses the outer envelope of a datagram into a MessageView.
		 *
		 * Does not decrypt or parse inner sections, allowing callers to verify the
		 * SECURITY tag before touching application or peer state.
		 *
		 * @param datagram Raw received UDP datagram bytes.
		 * @param out Output view populated on success; unspecified on failure.
		 * @param tag_len_bytes Expected tag length for the suite if a SECURITY section is present.
		 *                      If the SECURITY section is present and fewer than tag_len_bytes
		 * remain, returns Status::Truncated.
		 * @return Status::Ok on success, or an error status on malformed/truncated input.
		 */
		[[nodiscard]] static Status parse(helpers::Span<const std::uint8_t> datagram,
		                                  MessageView& out, std::size_t tag_len_bytes = 0);

		/**
		 * @brief Parses the outer envelope and derives the trailing tag length from SECURITY.suite.
		 * @param datagram Raw received UDP datagram bytes.
		 * @param out Output view populated on success; unspecified on failure.
		 * @return Status::Ok on success, Status::BadValue if the SECURITY suite is reserved/unknown,
		 *         or Status::Truncated if the header, SECURITY section, or tag is cut short.
		 */
		[[nodiscard]] static Status parse_with_suite_tag(helpers::Span<const std::uint8_t> datagram,
		                                                 MessageView& out);
	};

	/**
	 * @brief Single-pass iterator over the sections of a plaintext message body.
	 *
	 * Rejects reserved section types (0x9..0xE) and any SECURITY section (0x0), since
	 * SECURITY is only permitted as the first section handled by MessageView::parse().
	 */
	class SectionIterator {
	public:
		explicit constexpr SectionIterator(helpers::Span<const std::uint8_t> sections_bytes)
			: reader_(sections_bytes) {}

		/** @brief Returns true if no bytes remain to be read. */
		[[nodiscard]] constexpr bool done() const {
			return reader_.remaining() == 0u;
		}

		/** @brief Returns remaining unread bytes in the sections span. */
		[[nodiscard]] constexpr std::size_t remaining() const {
			return reader_.remaining();
		}

		/**
		 * @brief Decodes the next section in sequence order.
		 * @param out Populated with the decoded section on success; unspecified on failure.
		 * @return Status::Ok if a section was decoded, Status::Truncated if the section is
		 *         cut short, Status::UnknownSection for reserved/unexpected section types, or
		 *         another error from the underlying section decoder.
		 */
		[[nodiscard]] Status next(ParsedSection& out);

	private:
		Reader reader_;
	};

	/**
	 * @brief Lightweight builder for encoding a CommonHeader, optional SecuritySection,
	 *        and zero or more sections into a caller-owned buffer.
	 */
	class MessageBuilder {
	public:
		explicit MessageBuilder(helpers::Span<std::uint8_t> buffer)
			: writer_(buffer.data(), buffer.size()), buffer_(buffer) {}

		[[nodiscard]] Status write_header(const CommonHeader& header) {
			return header.encode(writer_);
		}

		[[nodiscard]] Status write_security(const SecuritySection& sec) {
			return sec.encode(writer_);
		}

		template <typename SectionT> [[nodiscard]] Status write_section(const SectionT& section) {
			return section.encode(writer_);
		}

		/** @brief Returns a view of the bytes written so far if no write has failed. */
		[[nodiscard]] helpers::Span<const std::uint8_t> written() const {
			return writer_.ok() ? buffer_.subspan(0, writer_.size())
			                    : helpers::Span<const std::uint8_t>{};
		}

		[[nodiscard]] bool ok() const {
			return writer_.ok();
		}
		[[nodiscard]] std::size_t size() const {
			return writer_.size();
		}

	private:
		Writer writer_;
		helpers::Span<std::uint8_t> buffer_;
	};

	static_assert(std::is_trivially_copyable_v<MessageView>);
	static_assert(std::is_standard_layout_v<MessageView>);

} // namespace licom::wire
