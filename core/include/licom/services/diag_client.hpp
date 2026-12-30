#pragma once

#if defined(LICOM_ENABLE_DIAG) && LICOM_ENABLE_DIAG

#include <cstdint>
#include <type_traits>

#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/diag.hpp"
#include "licom/services/typed_client.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/status.hpp"
#include "licom/types/reason.hpp"

namespace licom::services {

	namespace detail {

		template <auto OnOk, auto Second, auto Third>
		inline void dispatch_diag_error(types::ResponseStatus err_status,
		                                helpers::Span<const std::uint8_t> payload,
		                                const ResponseRxContext& ctx) {
			using S = std::decay_t<decltype(Second)>;
			using T = std::decay_t<decltype(Third)>;

			if constexpr (IsResponseErrHandler<S>::value) {
				invoke_response_error<Second>(err_status, payload, ctx);
			}
			else if constexpr (IsResponseErrHandler<T>::value) {
				invoke_response_error<Third>(err_status, payload, ctx);
			}
		}

		template <auto OnOk, typename T>
		inline void invoke_diag_ok(const T& value, const ResponseRxContext& ctx) {
			using Traits = FnTraits<decltype(OnOk)>;
			if constexpr (EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
				OnOk(value, ctx);
			}
			else {
				OnOk(value);
			}
		}

		template <auto OnOk> inline void invoke_diag_void(const ResponseRxContext& ctx) {
			using Traits = FnTraits<decltype(OnOk)>;
			if constexpr (EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
				OnOk(ctx);
			}
			else {
				OnOk();
			}
		}

	} // namespace detail

	/** @brief Thunk for DIAG ECHO (0x0000): passes raw echoed bytes to OnOk. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void diag_echo_thunk(types::ResponseStatus status,
	                            helpers::Span<const std::uint8_t> payload,
	                            const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}
		detail::invoke_diag_ok<OnOk>(payload, ctx);
	}

	/** @brief Thunk for DIAG STATUS (0x0001): decodes DiagStatus and dispatches to OnOk. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void diag_status_thunk(types::ResponseStatus status,
	                              helpers::Span<const std::uint8_t> payload,
	                              const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}

		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}

		simpleargs::ArgsReader r(payload);
		DiagStatus out{};
		std::uint8_t health_raw = 0u;
		if (r.read(out.uptime_ms) != Status::Ok || r.read(health_raw) != Status::Ok ||
		    r.read(out.active_peers) != Status::Ok || !r.at_end()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}
		out.health = HealthState(health_raw);
		detail::invoke_diag_ok<OnOk>(out, ctx);
	}

	/** @brief Thunk for DIAG COUNTERS (0x0002): decodes DiagCounters and dispatches to OnOk. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void diag_counters_thunk(types::ResponseStatus status,
	                                helpers::Span<const std::uint8_t> payload,
	                                const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}

		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}

		simpleargs::ArgsReader r(payload);
		DiagCounters c{};
		if (r.read(c.tx_messages) != Status::Ok || r.read(c.rx_messages) != Status::Ok ||
		    r.read(c.tx_failed) != Status::Ok || r.read(c.retransmissions) != Status::Ok ||
		    r.read(c.duplicates_suppressed) != Status::Ok ||
		    r.read(c.rx_dropped_invalid) != Status::Ok ||
		    r.read(c.request_timeouts) != Status::Ok || r.read(c.nacks_sent) != Status::Ok ||
		    r.read(c.nacks_received) != Status::Ok || r.read(c.resource_drops) != Status::Ok ||
		    !r.at_end()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}
		detail::invoke_diag_ok<OnOk>(c, ctx);
	}

	/** @brief Thunk for DIAG VERSION (0x0003): decodes DiagVersion and dispatches to OnOk. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void diag_version_thunk(types::ResponseStatus status,
	                               helpers::Span<const std::uint8_t> payload,
	                               const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}

		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}

		simpleargs::ArgsReader r(payload);
		DiagVersion v{};
		if (r.read(v.protocol_major) != Status::Ok || r.read(v.protocol_minor) != Status::Ok ||
		    r.read(v.firmware_version) != Status::Ok || r.read(v.build_hash) != Status::Ok ||
		    !r.at_end()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                 payload, ctx);
			return;
		}
		detail::invoke_diag_ok<OnOk>(v, ctx);
	}

	/** @brief Thunk for DIAG RESET (0x0004): invokes OnOk() or OnOk(ctx) on OK response. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void diag_reset_thunk(types::ResponseStatus status,
	                             helpers::Span<const std::uint8_t> payload,
	                             const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_diag_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}
		detail::invoke_diag_void<OnOk>(ctx);
	}

} // namespace licom::services

#endif // defined(LICOM_ENABLE_DIAG) && LICOM_ENABLE_DIAG
