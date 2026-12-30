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
		types::Priority prio = types::Priority::default_value();
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		/** @brief Sampling instant (see Node::now_us()). Filled in if only a deadline is set. */
		std::optional<std::uint32_t> timestamp_us{};
		std::optional<types::Duration> delivery_deadline{};
		std::optional<types::Duration> update_deadline{};
		std::optional<types::Duration> validity{};
#endif
#if LICOM_ENABLE_SECURITY
		/** @brief Optional pre-shared key_id override (nullopt = auto-select via IKeyStore). */
		std::optional<std::uint8_t> key_id{};
#endif
	};

	/** @brief Options for outgoing REQUEST sections. */
	struct RequestOptions {
		types::Priority prio = types::Priority::default_value();
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		std::optional<std::uint32_t> timestamp_us{};
		std::optional<types::Duration> exec_deadline{};
		std::optional<types::Duration> delivery_deadline{};
#endif
#if LICOM_ENABLE_SECURITY
		/** @brief Optional pre-shared key_id override (nullopt = auto-select via IKeyStore). */
		std::optional<std::uint8_t> key_id{};
#endif
		/** @brief Per-request timeout override (0 uses NodeConfig::request_timeout_ms). */
		std::uint32_t timeout_ms = 0u;
		/** @brief Optional user context pointer passed back to response/failure callbacks. */
		void* user_ctx = nullptr;
		/** @brief Optional output receiving the allocated transaction ID. */
		types::TransactionId* out_tx_id = nullptr;
	};

	/** @brief Options for outgoing RESPONSE sections. */
	struct ResponseOptions {
		types::Priority prio = types::Priority::default_value();
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_TIMING
		std::optional<std::uint32_t> timestamp_us{};
		std::optional<types::Duration> delivery_deadline{};
		std::optional<types::Duration> validity{};
#endif
#if LICOM_ENABLE_SECURITY
		/** @brief Optional pre-shared key_id override (nullopt = auto-select via IKeyStore). */
		std::optional<std::uint8_t> key_id{};
#endif
	};

	/** @brief Options for outgoing control sections (ADVERTISEMENT, SOLICITATION, SUBSCRIBE, ACK).
	 */
	struct ControlOptions {
		types::Priority prio = types::Priority::default_value();
		helpers::Span<const std::uint8_t> aux_data{};
#if LICOM_ENABLE_SECURITY
		/** @brief Optional pre-shared key_id override (nullopt = auto-select via IKeyStore). */
		std::optional<std::uint8_t> key_id{};
#endif
	};

	// ----- Rx Contexts ------

	/** @brief Metadata passed to incoming PUBLISH handlers. */
	struct PublishRxContext {
		types::TopicId topic{};
		types::NodeId sender{};
		const state::SectionModifiers& modifiers = {};
		void* user_ctx = nullptr;
	};

	/** @brief Metadata and reply options passed to incoming REQUEST handlers. */
	struct RequestRxContext {
		types::NodeId sender{};
		const state::SectionModifiers& modifiers = {};
		ResponseOptions& reply_opts; // Mutable so the handler can set prio/aux_data/timing/key_id
		void* user_ctx = nullptr;
	};

	/** @brief Metadata passed to control-section modifier observers. */
	struct ControlRxContext {
		wire::SectionType target_section{};
		types::NodeId sender{};
		const state::SectionModifiers& modifiers = {};
		void* user_ctx = nullptr;
	};

	/** @brief Metadata passed to incoming RESPONSE handlers. */
	struct ResponseRxContext {
		types::NodeId sender{};
		types::ApplicationService srv{};
		types::TransactionId tx_id{};
		const state::SectionModifiers& modifiers = {};
		void* user_ctx = nullptr;
	};

	/** @brief Metadata passed to outgoing request failure handlers. */
	struct RequestFailureRxContext {
		types::NodeId dest{};
		types::ApplicationService srv{};
		types::TransactionId tx_id{};
		void* user_ctx = nullptr;
	};
} // namespace licom
