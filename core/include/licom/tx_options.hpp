#pragma once

#include <cstdint>
#include <optional>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/types/duration.hpp"
#include "licom/types/priority.hpp"

namespace licom {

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

} // namespace licom
