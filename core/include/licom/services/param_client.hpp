#pragma once

#if LICOM_ENABLE_PARAM

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/typed_client.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"

namespace licom::services {

	/** @brief Zero-copy view of a single PARAM descriptor decoded from a 0xFFFF response. */
	struct ParamDescriptorView {
		types::EndpointId endpoint_id{};
		std::string_view name{};
		helpers::Span<const std::uint8_t> type_spec{};
		bool read_only = false;
		bool non_volatile = false;
	};

	/** @brief Paginated result passed to the param_inspect() success callback. */
	struct ParamInspectResult {
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		helpers::Span<const ParamDescriptorView> entries{};
	};

	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void param_response_thunk(types::ResponseStatus status,
	                                 helpers::Span<const std::uint8_t> payload,
	                                 const ResponseRxContext& ctx) {
		detail::typed_response_thunk<OnOk, Second, Third>(status, payload, ctx);
	}

	// Decode a 0xFFFF PARAM introspection page and dispatch to OnOk / app error handler.
	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void param_inspect_thunk(types::ResponseStatus status,
	                                helpers::Span<const std::uint8_t> payload,
	                                const ResponseRxContext& ctx) {
		using S = std::decay_t<decltype(Second)>;
		using T = std::decay_t<decltype(Third)>;

		auto dispatch_err = [&](types::ResponseStatus err_status) {
			if constexpr (detail::IsResponseErrHandler<S>::value) {
				detail::invoke_response_error<Second>(err_status, payload, ctx);
			}
			else if constexpr (detail::IsResponseErrHandler<T>::value) {
				detail::invoke_response_error<Third>(err_status, payload, ctx);
			}
		};

		if (status != types::ResponseStatus::ok()) {
			dispatch_err(status);
			return;
		}

		simpleargs::ArgsReader reader(payload);
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		if (reader.read(total) != Status::Ok || reader.read(count) != Status::Ok) {
			dispatch_err(types::ResponseStatus::bad_args());
			return;
		}

		constexpr std::size_t kMaxEntries = 32u;
		std::array<ParamDescriptorView, kMaxEntries> views{};
		std::size_t parsed = 0u;

		for (std::uint16_t i = 0u; i < count && parsed < kMaxEntries; ++i) {
			std::uint16_t ep_id = 0u;
			ParamDescriptorView v{};
			if (reader.read(ep_id) != Status::Ok || reader.read_str(v.name) != Status::Ok ||
			    reader.read_bytes(v.type_spec) != Status::Ok ||
			    reader.read(v.read_only) != Status::Ok ||
			    reader.read(v.non_volatile) != Status::Ok) {
				dispatch_err(types::ResponseStatus::bad_args());
				return;
			}
			v.endpoint_id = types::EndpointId(ep_id);
			views[parsed++] = v;
		}

		const ParamInspectResult result{
			total,
			static_cast<std::uint16_t>(parsed),
			helpers::Span<const ParamDescriptorView>(views.data(), parsed),
		};

		using Traits = detail::FnTraits<decltype(OnOk)>;
		if constexpr (detail::EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
			OnOk(result, ctx);
		}
		else {
			OnOk(result);
		}
	}

} // namespace licom::services

#endif // LICOM_ENABLE_PARAM
