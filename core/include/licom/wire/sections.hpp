#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/types/security.hpp"
#include "licom/types/pubsub.hpp"
#include "licom/types/requests.hpp"
#include "licom/types/modifiers.hpp"
#include "licom/wire/reader.hpp"
#include "licom/wire/writer.hpp"
#include "licom/types/capabilities.hpp"

namespace licom::wire {
	/**
	 * @brief Wire layout of the SECURITY message section (stype 0x0, Section 4.1).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x0) and security suite (bits 3-0)
	 * - byte 1: key_id (u8)
	 * - bytes 2-5: crypto_seq (u32)
	 */
	struct SecuritySection {
		inline static constexpr std::size_t kSize = 6;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x00u;

		/** @brief Security suite. */
		types::SecuritySuite suite{};

		/** @brief Pre-shared key identifier. */
		std::uint8_t key_id = 0;

		/** @brief Cryptographic sequence counter. */
		types::CryptoSequence crypto_seq{};

		/**
		 * @brief Decodes a SecuritySection from the reader.
		 * @param in Byte reader positioned at the start of the SECURITY section.
		 * @param out Output section populated on success; unspecified on failure.
		 * @return Status::Ok on success, Status::Truncated if fewer than kSize bytes remain,
		 *         or another error status on failure.
		 */
		[[nodiscard]] static Status decode(Reader& in, SecuritySection& out);

		/**
		 * @brief Encodes this SecuritySection into the writer.
		 * @param out Byte writer with space for at least kSize bytes.
		 * @return Status::Ok on success, Status::BufferFull if space is insufficient,
		 *         or another error status on failure.
		 */
		[[nodiscard]] Status encode(Writer& out) const;

		friend constexpr bool operator==(const SecuritySection& a, const SecuritySection& b) {
			return a.suite == b.suite && a.key_id == b.key_id && a.crypto_seq == b.crypto_seq;
		}

		friend constexpr bool operator!=(const SecuritySection& a, const SecuritySection& b) {
			return !(a == b);
		}
	};

	/**
	 * @brief Wire layout of the ACK message section (stype 0x1, Section 4.2).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x1), reserved R (bits 3-1 = 0), N flag (bit 0: 0 = ACK, 1
	 * = NACK)
	 * - byte 1: reason (u8, NackReason; 0 when N=0)
	 * - bytes 2-3: seq (u16, sequence number being acknowledged)
	 */
	struct AckSection {
		inline static constexpr std::size_t kSize = 4;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x10u;

		/** @brief True for negative acknowledgment (N=1), false for positive ACK (N=0). */
		bool nack = false;

		/** @brief NACK reason code (0 when N=0). */
		types::NackReason reason{};

		/** @brief Sequence number of the acknowledged message. */
		types::SequenceNumber seq{};

		/**
		 * @brief Decodes an AckSection from the reader.
		 * @param in Byte reader positioned at the start of the ACK section.
		 * @param out Output section populated on success; unspecified on failure.
		 * @return Status::Ok on success, Status::Truncated if fewer than kSize bytes remain,
		 *         or another error status on failure.
		 */
		[[nodiscard]] static Status decode(Reader& in, AckSection& out);

		/**
		 * @brief Encodes this AckSection into the writer.
		 * @param out Byte writer with space for at least kSize bytes.
		 * @return Status::Ok on success, Status::BufferFull if space is insufficient,
		 *         or another error status on failure.
		 */
		[[nodiscard]] Status encode(Writer& out) const;

		friend constexpr bool operator==(const AckSection& a, const AckSection& b) {
			return a.nack == b.nack && a.reason == b.reason && a.seq == b.seq;
		}

		friend constexpr bool operator!=(const AckSection& a, const AckSection& b) {
			return !(a == b);
		}
	};

	/**
	 * @brief Wire layout of the SOLICITATION message section (stype 0x2).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x2), reserved R (bits 3-1 = 0), P flag (bit 0: 0 =
	 * discovery, 1 = address probe)
	 * - byte 1: length (u8, payload byte count; 0 when P=0, non-zero when P=1)
	 * - bytes 2-3: target_id (u16 little-endian, target/probed NodeId)
	 * - bytes 4..(4+length-1): solicitation payload (length bytes, omitted when length == 0)
	 */
	struct SolicitationSection {
		inline static constexpr std::size_t kHeaderSize = 4;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x20u;

		/** @brief True for address probe (P=1), false for discovery query (P=0). */
		bool probe = false;

		/** @brief Target/probed node identifier. */
		types::NodeId target_id{};

		/** @brief Non-owning view of the solicitation payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		/**
		 * @brief Decodes a SolicitationSection from the reader.
		 * @param in Byte reader positioned at the start of the SOLICITATION section.
		 * @param out Output section populated on success; unspecified on failure (payload points
		 * into reader backing buffer).
		 * @return Status::Ok on success, Status::Truncated if header or payload bytes are missing,
		 *         Status::BadValue if protocol invariants are violated, or another error status on
		 * failure.
		 */
		[[nodiscard]] static Status decode(Reader& in, SolicitationSection& out);

		/**
		 * @brief Encodes this SolicitationSection into the writer.
		 * @param out Byte writer with space for kHeaderSize plus payload bytes.
		 * @return Status::Ok on success, Status::BufferFull if space is insufficient,
		 *         or another error status on failure.
		 */
		[[nodiscard]] Status encode(Writer& out) const;
	};

	/**
	 * @brief Wire layout of the ADVERTISEMENT message section (stype 0x3).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x3), ver (bits 3-1, 3 bits), U flag (bit 0: 0 = ms, 1 =
	 * s)
	 * - byte 1: length (u8, payload byte count)
	 * - bytes 2-3: ttl (u16 little-endian, validity in ms or s according to U)
	 * - bytes 4-11: capabilities (64-bit Capabilities field)
	 * - bytes 12..(12+length-1): advertisement payload (length bytes)
	 */
	struct AdvertisementSection {
		inline static constexpr std::size_t kHeaderSize = 12;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x30u;

		/** @brief Protocol major version (3 bits, 0..7). */
		std::uint8_t ver = config::kProtocolVersionMajor;

		/** @brief TTL unit flag: true for seconds (U=1), false for milliseconds (U=0). */
		bool ttl_in_seconds = false;

		/** @brief Time-to-Live value in milliseconds or seconds. */
		std::uint16_t ttl = 0;

		/** @brief Advertised 64-bit node capabilities and requirements. */
		types::Capabilities capabilities{};

		/** @brief Non-owning view of the advertisement payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		/**
		 * @brief Decodes an AdvertisementSection from the reader.
		 * @param in Byte reader positioned at the start of the ADVERTISEMENT section.
		 * @param out Output section populated on success; unspecified on failure (payload points
		 *        into reader backing buffer).
		 * @return Status::Ok on success, Status::Truncated if header or payload bytes are missing,
		 *         or another error status on failure.
		 */
		[[nodiscard]] static Status decode(Reader& in, AdvertisementSection& out);

		/**
		 * @brief Encodes this AdvertisementSection into the writer.
		 * @param out Byte writer with space for kHeaderSize plus payload bytes.
		 * @return Status::Ok on success, Status::BadValue if payload exceeds u8 length,
		 *         Status::BufferFull if space is insufficient, or another error status on failure.
		 */
		[[nodiscard]] Status encode(Writer& out) const;
	};

	/**
	 * @brief Wire layout of the SUBSCRIBE message section (stype 0x4).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x4), reserved R (bits 3-1 = 0), U flag (bit 0: 0 =
	 * subscribe, 1 = unsubscribe)
	 * - bytes 1-2: topic_id (u16, target topic identifier)
	 */
	struct SubscribeSection {
		inline static constexpr std::size_t kSize = 3;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x40u;

		/** @brief True to unsubscribe (U=1), false to subscribe (U=0). */
		bool unsubscribe = false;

		/** @brief Target topic identifier. */
		types::TopicId topic_id{};

		/**
		 * @brief Decodes a SubscribeSection from the reader.
		 * @param in Byte reader positioned at the start of the SUBSCRIBE section.
		 * @param out Output section populated on success; unspecified on failure.
		 * @return Status::Ok on success, or Status::Truncated if fewer than kSize bytes remain.
		 */
		[[nodiscard]] static Status decode(Reader& in, SubscribeSection& out);

		/**
		 * @brief Encodes this SubscribeSection into the writer.
		 * @param out Byte writer with space for at least kSize bytes.
		 * @return Status::Ok on success, or Status::BufferFull if space is insufficient.
		 */
		[[nodiscard]] Status encode(Writer& out) const;

		friend constexpr bool operator==(const SubscribeSection& a, const SubscribeSection& b) {
			return a.unsubscribe == b.unsubscribe && a.topic_id == b.topic_id;
		}

		friend constexpr bool operator!=(const SubscribeSection& a, const SubscribeSection& b) {
			return !(a == b);
		}
	};

	/**
	 * @brief Wire layout of the PUBLISH message section (stype 0x5).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x5), reserved R (bits 3-0 = 0)
	 * - bytes 1-2: length (u16, payload byte count)
	 * - bytes 3-4: topic_id (u16, published topic identifier)
	 * - bytes 5..(5+length-1): topic payload (length bytes)
	 */
	struct PublishSection {
		inline static constexpr std::size_t kHeaderSize = 5;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x50u;

		/** @brief Published topic identifier. */
		types::TopicId topic_id{};

		/** @brief Non-owning view of the topic payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		/**
		 * @brief Decodes a PublishSection from the reader.
		 * @param in Byte reader positioned at the start of the PUBLISH section.
		 * @param out Output section populated on success; unspecified on failure (payload points
		 *        into reader backing buffer).
		 * @return Status::Ok on success, or Status::Truncated if header or payload bytes are
		 * missing.
		 */
		[[nodiscard]] static Status decode(Reader& in, PublishSection& out);

		/**
		 * @brief Encodes this PublishSection into the writer.
		 * @param out Byte writer with space for kHeaderSize plus payload bytes.
		 * @return Status::Ok on success, Status::BadValue if payload exceeds u16 length,
		 *         or Status::BufferFull if space is insufficient.
		 */
		[[nodiscard]] Status encode(Writer& out) const;
	};

	/**
	 * @brief Wire layout of the REQUEST message section (stype 0x6).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x6), srv (bits 3-1, 3 bits), reserved R (bit 0 = 0)
	 * - byte 1: tx_id (u8, TransactionId)
	 * - bytes 2-3: length (u16, payload byte count)
	 * - bytes 4-5: endpoint_id (u16, EndpointId)
	 * - bytes 6..(6+length-1): service payload (length bytes)
	 */
	struct RequestSection {
		inline static constexpr std::size_t kHeaderSize = 6;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x60u;

		/** @brief Application service identifier (3 bits). */
		types::ApplicationService srv{};

		/** @brief Transaction identifier. */
		types::TransactionId tx_id{};

		/** @brief Target endpoint identifier. */
		types::EndpointId endpoint_id{};

		/** @brief Non-owning view of the service payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		/**
		 * @brief Decodes a RequestSection from the reader.
		 * @param in Byte reader positioned at the start of the REQUEST section.
		 * @param out Output section populated on success; unspecified on failure (payload points
		 *        into reader backing buffer).
		 * @return Status::Ok on success, or Status::Truncated if header or payload bytes are
		 * missing.
		 */
		[[nodiscard]] static Status decode(Reader& in, RequestSection& out);

		/**
		 * @brief Encodes this RequestSection into the writer.
		 * @param out Byte writer with space for kHeaderSize plus payload bytes.
		 * @return Status::Ok on success, Status::BadValue if payload exceeds u16 length,
		 *         or Status::BufferFull if space is insufficient.
		 */
		[[nodiscard]] Status encode(Writer& out) const;
	};

	/**
	 * @brief Wire layout of the RESPONSE message section (stype 0x7).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x7), srv (bits 3-1, 3 bits), reserved R (bit 0 = 0)
	 * - byte 1: tx_id (u8, TransactionId)
	 * - bytes 2-3: length (u16, payload byte count)
	 * - byte 4: status (u8, ResponseStatus)
	 * - bytes 5..(5+length-1): service payload (length bytes)
	 */
	struct ResponseSection {
		inline static constexpr std::size_t kHeaderSize = 5;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x70u;

		/** @brief Mirrored application service identifier (3 bits). */
		types::ApplicationService srv{};

		/** @brief Mirrored transaction identifier. */
		types::TransactionId tx_id{};

		/** @brief Response status code. */
		types::ResponseStatus status{};

		/** @brief Non-owning view of the service payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		/**
		 * @brief Decodes a ResponseSection from the reader.
		 * @param in Byte reader positioned at the start of the RESPONSE section.
		 * @param out Output section populated on success; unspecified on failure (payload points
		 *        into reader backing buffer).
		 * @return Status::Ok on success, or Status::Truncated if header or payload bytes are
		 * missing.
		 */
		[[nodiscard]] static Status decode(Reader& in, ResponseSection& out);

		/**
		 * @brief Encodes this ResponseSection into the writer.
		 * @param out Byte writer with space for kHeaderSize plus payload bytes.
		 * @return Status::Ok on success, Status::BadValue if payload exceeds u16 length,
		 *         or Status::BufferFull if space is insufficient.
		 */
		[[nodiscard]] Status encode(Writer& out) const;
	};

	/**
	 * @brief Wire layout of the TIMING message section (stype 0x8).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0x8), U flag (bit 3: 0 = us, 1 = s), ttype (bits 2-0, 3
	 * bits)
	 * - bytes 1-4: time (u32)
	 */
	struct TimingSection {
		inline static constexpr std::size_t kSize = 5;
		inline static constexpr std::uint8_t kSectionTypeBits = 0x80u;

		/** @brief True for seconds (U=1), false for microseconds (U=0). */
		bool time_in_seconds = false;

		/** @brief Semantic timing type (3 bits). */
		types::TimingType ttype{};

		/** @brief Time value in microseconds or seconds. */
		std::uint32_t time = 0;

		[[nodiscard]] static Status decode(Reader& in, TimingSection& out);
		[[nodiscard]] Status encode(Writer& out) const;

		friend constexpr bool operator==(const TimingSection& a, const TimingSection& b) {
			return a.time_in_seconds == b.time_in_seconds && a.ttype == b.ttype && a.time == b.time;
		}
		friend constexpr bool operator!=(const TimingSection& a, const TimingSection& b) {
			return !(a == b);
		}
	};

	/**
	 * @brief Wire layout of the EXTENSION message section (stype 0xF).
	 * @details Layout:
	 * - byte 0: section type (bits 7-4 = 0xF), vend (bits 3-1, 3 bits), C flag (bit 0: critical)
	 * - byte 1: etype (u8, ExtensionType)
	 * - bytes 2-3: length (u16, payload byte count)
	 * - bytes 4..(4+length-1): extension payload (length bytes)
	 */
	struct ExtensionSection {
		inline static constexpr std::size_t kHeaderSize = 4;
		inline static constexpr std::uint8_t kSectionTypeBits = 0xF0u;

		/** @brief True if unknown extension requires halting and discarding the message (C=1). */
		bool critical = false;

		/** @brief Vendor extension set identifier (3 bits). */
		types::VendorExtensionSet vend = types::VendorExtensionSet::Specification;

		/** @brief Extension type identifier. */
		types::ExtensionType etype{};

		/** @brief Non-owning view of the extension payload bytes. */
		helpers::Span<const std::uint8_t> payload{};

		[[nodiscard]] static Status decode(Reader& in, ExtensionSection& out);
		[[nodiscard]] Status encode(Writer& out) const;
	};

	static_assert(std::is_trivially_copyable_v<TimingSection>);
	static_assert(std::is_standard_layout_v<TimingSection>);
	static_assert(std::is_trivially_copyable_v<ExtensionSection>);
	static_assert(std::is_standard_layout_v<ExtensionSection>);
	static_assert(std::is_trivially_copyable_v<RequestSection>);
	static_assert(std::is_standard_layout_v<RequestSection>);
	static_assert(std::is_trivially_copyable_v<ResponseSection>);
	static_assert(std::is_standard_layout_v<ResponseSection>);
	static_assert(std::is_trivially_copyable_v<SubscribeSection>);
	static_assert(std::is_standard_layout_v<SubscribeSection>);
	static_assert(std::is_trivially_copyable_v<PublishSection>);
	static_assert(std::is_standard_layout_v<PublishSection>);
	static_assert(std::is_trivially_copyable_v<AdvertisementSection>);
	static_assert(std::is_standard_layout_v<AdvertisementSection>);
	static_assert(std::is_trivially_copyable_v<SolicitationSection>);
	static_assert(std::is_standard_layout_v<SolicitationSection>);
	static_assert(std::is_trivially_copyable_v<SecuritySection>);
	static_assert(std::is_standard_layout_v<SecuritySection>);
	static_assert(std::is_trivially_copyable_v<AckSection>);
	static_assert(std::is_standard_layout_v<AckSection>);

} // namespace licom::wire
