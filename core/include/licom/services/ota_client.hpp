#pragma once

#if defined(LICOM_ENABLE_OTA) && LICOM_ENABLE_OTA

#include <cstdint>
#include <type_traits>

#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/ota.hpp"
#include "licom/services/typed_client.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/status.hpp"
#include "licom/types/reason.hpp"

namespace licom::services {

	namespace detail {

		template <auto OnOk, auto Second, auto Third>
		inline void dispatch_ota_error(types::ResponseStatus err_status,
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
		inline void invoke_ota_ok(const T& value, const ResponseRxContext& ctx) {
			using Traits = FnTraits<decltype(OnOk)>;
			if constexpr (EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
				OnOk(value, ctx);
			}
			else {
				OnOk(value);
			}
		}

		template <auto OnOk> inline void invoke_ota_void(const ResponseRxContext& ctx) {
			using Traits = FnTraits<decltype(OnOk)>;
			if constexpr (EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
				OnOk(ctx);
			}
			else {
				OnOk();
			}
		}

	} // namespace detail

	/** @brief Thunk for OTA BEGIN (0x0000): decodes OtaBeginResult and dispatches to OnOk. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void ota_begin_thunk(types::ResponseStatus status,
	                            helpers::Span<const std::uint8_t> payload,
	                            const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_ota_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}

		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			detail::dispatch_ota_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                payload, ctx);
			return;
		}

		simpleargs::ArgsReader r(payload);
		OtaBeginResult out{};
		if (r.read(out.session_id) != Status::Ok ||
		    r.read(out.accepted_max_chunk) != Status::Ok || !r.at_end()) {
			detail::dispatch_ota_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                payload, ctx);
			return;
		}
		detail::invoke_ota_ok<OnOk>(out, ctx);
	}

	/** @brief Thunk for OTA CHUNK (0x0001): decodes next expected offset U32 and dispatches. */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void ota_chunk_thunk(types::ResponseStatus status,
	                            helpers::Span<const std::uint8_t> payload,
	                            const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_ota_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}

		if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
			detail::dispatch_ota_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                payload, ctx);
			return;
		}

		simpleargs::ArgsReader r(payload);
		std::uint32_t next_offset = 0u;
		if (r.read(next_offset) != Status::Ok || !r.at_end()) {
			detail::dispatch_ota_error<OnOk, Second, Third>(types::ResponseStatus::bad_args(),
			                                                payload, ctx);
			return;
		}
		detail::invoke_ota_ok<OnOk>(next_offset, ctx);
	}

	/** @brief Thunk for OTA VERIFY (0x0002) and ABORT (0x0003): invokes OnOk() or OnOk(ctx). */
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void ota_void_thunk(types::ResponseStatus status,
	                           helpers::Span<const std::uint8_t> payload,
	                           const ResponseRxContext& ctx) {
		if (status != types::ResponseStatus::ok()) {
			detail::dispatch_ota_error<OnOk, Second, Third>(status, payload, ctx);
			return;
		}
		detail::invoke_ota_void<OnOk>(ctx);
	}

} // namespace licom::services

#endif // defined(LICOM_ENABLE_OTA) && LICOM_ENABLE_OTA

