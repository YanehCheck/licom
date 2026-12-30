#pragma once

#include <cstdint>
#include <optional>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/duration.hpp"
#include "licom/types/priority.hpp"
#include "licom/wire/message.hpp"

namespace licom {

	// ----- Message options ------

	/** @brief Options for outgoing PUBLISH sections. */
	struct PublishOptions {
		///< Wire and local scheduling priority.
		types::Priority prio = types::Priority::default_value();
		///< Optional raw EAUXDATA extension payload attached to the section.
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		///< Sampling instant (see Node::now_us()). Auto-filled if only delivery_deadline is set.
		std::optional<std::uint32_t> timestamp_us{};
		///< Max allowed transit time before the receiver drops the message.
		std::optional<types::Duration> delivery_deadline{};
		///< Expected interval until the next publish update on this topic.
		std::optional<types::Duration> update_deadline{};
		///< How long the published value remains valid after timestamp_us (or reception).
		std::optional<types::Duration> validity{};
#endif
#if LICOM_ENABLE_SECURITY
		///< Pre-shared key_id override (nullopt = auto-select via IKeyStore).
		std::optional<std::uint8_t> key_id{};
#endif
	};

	/** @brief Options for outgoing REQUEST sections. */
	struct RequestOptions {
		///< Wire and local scheduling priority.
		types::Priority prio = types::Priority::default_value();
		///< Optional raw EAUXDATA extension payload attached to the section.
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		///< Request creation instant (see PublishOptions::timestamp_us).
		std::optional<std::uint32_t> timestamp_us{};
		///< Hint telling the server how long it has to execute the request.
		std::optional<types::Duration> exec_deadline{};
		///< Max allowed transit time before the server drops the request.
		std::optional<types::Duration> delivery_deadline{};
#endif
#if LICOM_ENABLE_SECURITY
		///< Pre-shared key_id override (nullopt = auto-select via IKeyStore).
		std::optional<std::uint8_t> key_id{};
#endif
		///< Per-request timeout override in ms (0 uses NodeConfig::request_timeout_ms).
		std::uint32_t timeout_ms = 0u;
		///< User context pointer forwarded to response and failure callbacks.
		void* user_ctx = nullptr;
		///< Optional debug output receiving the allocated transaction ID.
		types::TransactionId* out_tx_id = nullptr;
	};

	/** @brief Options for outgoing RESPONSE sections. */
	struct ResponseOptions {
		///< Wire and local scheduling priority.
		types::Priority prio = types::Priority::default_value();
		///< Optional raw EAUXDATA extension payload attached to the section.
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		///< Response creation instant (see PublishOptions::timestamp_us).
		std::optional<std::uint32_t> timestamp_us{};
		///< Max allowed transit time before the client drops the response.
		std::optional<types::Duration> delivery_deadline{};
		///< How long the response payload remains valid after timestamp_us (or reception).
		std::optional<types::Duration> validity{};
#endif
#if LICOM_ENABLE_SECURITY
		///< Pre-shared key_id override (nullopt = auto-select via IKeyStore).
		std::optional<std::uint8_t> key_id{};
#endif
	};

	/** @brief Options for outgoing control sections (ADVERTISEMENT, SOLICITATION, SUBSCRIBE, ACK).
	 */
	struct ControlOptions {
		///< Wire and local scheduling priority.
		types::Priority prio = types::Priority::default_value();
		///< Optional raw EAUXDATA extension payload attached to the section.
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_SECURITY
		///< Pre-shared key_id override (nullopt = auto-select via IKeyStore).
		std::optional<std::uint8_t> key_id{};
#endif
	};

	// ----- Rx Contexts ------

	/** @brief Metadata passed to incoming PUBLISH handlers. */
	struct PublishRxContext {
		types::TopicId topic{}; ///< Topic ID of the received publication.
		types::NodeId sender{}; ///< NodeId of the publishing peer.
		const state::SectionModifiers&
			modifiers;            ///< Timing and extension modifiers on this section.
		void* user_ctx = nullptr; ///< User context registered with the handler.
	};

	/** @brief Metadata and reply options passed to incoming REQUEST handlers. */
	struct RequestRxContext {
		types::NodeId sender{}; ///< NodeId of the requesting peer.
		const state::SectionModifiers&
			modifiers;               ///< Timing and extension modifiers on this request.
		ResponseOptions& reply_opts; ///< Mutable options for the outgoing response (prio, timing,
		                             ///< key_id, aux_data).
		void* user_ctx = nullptr;    ///< User context registered with the endpoint handler.
	};

	/** @brief Metadata passed to control-section modifier observers. */
	struct ControlRxContext {
		wire::SectionType target_section{}; ///< Control section type the modifiers applied to.
		types::NodeId sender{};             ///< NodeId of the peer that sent the control section.
		const state::SectionModifiers&
			modifiers;            ///< Timing and extension modifiers on that section.
		void* user_ctx = nullptr; ///< User context registered with the observer.
	};

	/** @brief Metadata passed to incoming RESPONSE handlers. */
	struct ResponseRxContext {
		types::NodeId sender{};          ///< NodeId of the responding peer.
		types::ApplicationService srv{}; ///< Service ID matching the original request.
		types::TransactionId tx_id{};    ///< Transaction ID matching the original request.
		const state::SectionModifiers&
			modifiers;            ///< Timing and extension modifiers on this response.
		void* user_ctx = nullptr; ///< User context supplied in RequestOptions::user_ctx.
	};

	/** @brief Metadata passed to outgoing request failure handlers. */
	struct RequestFailureContext {
		types::NodeId dest{};            ///< Target NodeId the failed request was sent to.
		types::ApplicationService srv{}; ///< Service ID of the failed request.
		types::TransactionId tx_id{};    ///< Transaction ID of the failed request.
		void* user_ctx = nullptr;        ///< User context supplied in RequestOptions::user_ctx.
	};

} // namespace licom
