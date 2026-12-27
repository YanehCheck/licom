#pragma once

#if LICOM_ENABLE_RPC

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

#include "licom/config.hpp"
#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/simpleargs/writer.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/types/requests.hpp"

namespace licom::services {

	struct RpcDescriptorView {
		types::EndpointId endpoint_id{};
		std::string_view name{};
		std::uint8_t argc = 0u;
		helpers::Span<const std::uint8_t> arg_specs{};
		std::uint8_t retc = 0u;
		helpers::Span<const std::uint8_t> ret_specs{};
	};

	struct RpcInspectResult {
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		helpers::Span<const RpcDescriptorView> entries{};
	};

	// Function-pointer traits

	template <typename T> struct FnTraits;

	template <typename R, typename... Args> struct FnTraits<R (*)(Args...)> {
		using Return = R;
		using ArgsTuple = std::tuple<Args...>;
		static constexpr std::size_t kArity = sizeof...(Args);
	};

	template <typename R, typename... Args>
	struct FnTraits<R (*)(Args...) noexcept> : FnTraits<R (*)(Args...)> {};

	template <typename R, typename... Args>
	struct FnTraits<R (&)(Args...)> : FnTraits<R (*)(Args...)> {};

	template <typename R, typename... Args>
	struct FnTraits<R (&)(Args...) noexcept> : FnTraits<R (*)(Args...)> {};

	template <typename T> struct IsTransportErrHandler : std::false_type {};
	template <> struct IsTransportErrHandler<state::RequestFailureCallback> : std::true_type {};

	template <typename T> struct IsResponseErrHandler : std::false_type {};
	template <>
	struct IsResponseErrHandler<void (*)(types::ResponseStatus, helpers::Span<const std::uint8_t>)>
		: std::true_type {};
	template <>
	struct IsResponseErrHandler<void (*)(types::ResponseStatus, helpers::Span<const std::uint8_t>,
	                                     const ResponseRxContext&)> : std::true_type {};

	template <typename T> struct IsNullptr : std::is_same<std::decay_t<T>, std::nullptr_t> {};
	template <typename T> struct IsSpan : std::false_type {};
	template <typename T> struct IsSpan<helpers::Span<T>> : std::true_type {};

	// SimpleArgs enc/dec helpers

	template <typename T> inline void encode_one(simpleargs::ArgsWriter& w, const T& v) {
		using D = std::decay_t<T>;
		if constexpr (std::is_same_v<D, std::string_view>) {
			w.put_str(v);
		}
		else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
			w.put_bytes(v);
		}
		else if constexpr (IsSpan<D>::value) {
			w.put_array(v);
		}
		else if constexpr (std::is_same_v<D, std::nullptr_t>) {
			w.put_void();
		}
		else {
			w.put(v);
		}
	}

	template <typename... Args>
	[[nodiscard]] inline Status encode_args(simpleargs::ArgsWriter& w, const Args&... args) {
		(encode_one(w, args), ...);
		return w.ok() ? Status::Ok : Status::NoResources;
	}

	template <typename T>
	[[nodiscard]] inline Status decode_one(simpleargs::ArgsReader& r, T& out) {
		using D = std::decay_t<T>;
		if constexpr (std::is_same_v<D, std::string_view>) {
			return r.read_str(out);
		}
		else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
			return r.read_bytes(out);
		}
		else if constexpr (std::is_same_v<D, simpleargs::ArrayView>) {
			return r.read_array(out);
		}
		else {
			return r.read(out);
		}
	}

	template <typename Tuple, std::size_t... Is>
	[[nodiscard]] inline Status decode_tuple_impl(simpleargs::ArgsReader& r, Tuple& tup,
	                                              std::index_sequence<Is...>) {
		Status s = Status::Ok;
		((s == Status::Ok ? (s = decode_one(r, std::get<Is>(tup)), true) : false) && ...);
		return s;
	}

	// Detect if last parameter of a tuple is const ResponseRxContext&
	template <typename Tuple, bool NonEmpty = (std::tuple_size_v<Tuple> > 0u)>
	struct EndsWithResponseCtx : std::false_type {};

	template <typename Tuple> struct EndsWithResponseCtx<Tuple, true> {
		using Last = std::tuple_element_t<std::tuple_size_v<Tuple> - 1u, Tuple>;
		static constexpr bool value = std::is_same_v<Last, const ResponseRxContext&>;
	};

	template <typename Tuple, typename Seq> struct PrefixTuple;
	template <typename Tuple, std::size_t... Is>
	struct PrefixTuple<Tuple, std::index_sequence<Is...>> {
		using type = std::tuple<std::decay_t<std::tuple_element_t<Is, Tuple>>...>;
	};

	template <auto ErrFn>
	inline void invoke_response_error(types::ResponseStatus status,
	                                  helpers::Span<const std::uint8_t> payload,
	                                  const ResponseRxContext& ctx) {
		using Fn = std::decay_t<decltype(ErrFn)>;
		if constexpr (std::is_same_v<Fn, void (*)(types::ResponseStatus,
		                                          helpers::Span<const std::uint8_t>,
		                                          const ResponseRxContext&)>) {
			ErrFn(status, payload, ctx);
		}
		else if constexpr (std::is_same_v<Fn, void (*)(types::ResponseStatus,
		                                               helpers::Span<const std::uint8_t>)>) {
			ErrFn(status, payload);
		}
	}

	// Pick the response-error & transport-error handlers based on template args

	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void rpc_response_thunk(types::ResponseStatus status,
	                               helpers::Span<const std::uint8_t> payload,
	                               const ResponseRxContext& ctx) {
		using S = std::decay_t<decltype(Second)>;
		using T = std::decay_t<decltype(Third)>;

		auto dispatch_err = [&](types::ResponseStatus err_status) {
			if constexpr (IsResponseErrHandler<S>::value) {
				invoke_response_error<Second>(err_status, payload, ctx);
			}
			else if constexpr (IsResponseErrHandler<T>::value) {
				invoke_response_error<Third>(err_status, payload, ctx);
			}
		};

		if (status != types::ResponseStatus::ok()) {
			dispatch_err(status);
			return;
		}

		using Traits = FnTraits<decltype(OnOk)>;
		using RawArgs = typename Traits::ArgsTuple;
		constexpr bool kHasCtx = EndsWithResponseCtx<RawArgs>::value;
		constexpr std::size_t kValCount = kHasCtx ? (Traits::kArity - 1u) : Traits::kArity;
		using ValuesTuple =
			typename PrefixTuple<RawArgs, std::make_index_sequence<kValCount>>::type;

		ValuesTuple values{};
		if constexpr (kValCount > 0u) {
			simpleargs::ArgsReader reader(payload);
			if (decode_tuple_impl(reader, values, std::make_index_sequence<kValCount>{}) !=
			    Status::Ok) {
				dispatch_err(types::ResponseStatus::bad_args());
				return;
			}
		}

		if constexpr (kHasCtx) {
			std::apply([&](auto&... vs) { OnOk(vs..., ctx); }, values);
		}
		else {
			std::apply([&](auto&... vs) { OnOk(vs...); }, values);
		}
	}

	template <auto OnOk, auto Second = nullptr, auto Third = nullptr>
	inline void rpc_inspect_thunk(types::ResponseStatus status,
	                              helpers::Span<const std::uint8_t> payload,
	                              const ResponseRxContext& ctx) {
		using S = std::decay_t<decltype(Second)>;
		using T = std::decay_t<decltype(Third)>;

		auto dispatch_err = [&](types::ResponseStatus err_status) {
			if constexpr (IsResponseErrHandler<S>::value) {
				invoke_response_error<Second>(err_status, payload, ctx);
			}
			else if constexpr (IsResponseErrHandler<T>::value) {
				invoke_response_error<Third>(err_status, payload, ctx);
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

		constexpr std::size_t kMaxEntries = 16u;
		std::array<RpcDescriptorView, kMaxEntries> views{};
		std::size_t parsed = 0u;

		for (std::uint16_t i = 0u; i < count && parsed < kMaxEntries; ++i) {
			std::uint16_t ep_id = 0u;
			RpcDescriptorView v{};
			if (reader.read(ep_id) != Status::Ok || reader.read_str(v.name) != Status::Ok ||
			    reader.read(v.argc) != Status::Ok || reader.read_bytes(v.arg_specs) != Status::Ok ||
			    reader.read(v.retc) != Status::Ok || reader.read_bytes(v.ret_specs) != Status::Ok) {
				dispatch_err(types::ResponseStatus::bad_args());
				return;
			}
			v.endpoint_id = types::EndpointId(ep_id);
			views[parsed++] = v;
		}

		const RpcInspectResult result{
			total,
			static_cast<std::uint16_t>(parsed),
			helpers::Span<const RpcDescriptorView>(views.data(), parsed),
		};

		using Traits = FnTraits<decltype(OnOk)>;
		if constexpr (EndsWithResponseCtx<typename Traits::ArgsTuple>::value) {
			OnOk(result, ctx);
		}
		else {
			OnOk(result);
		}
	}

	template <auto Second, auto Third>
	[[nodiscard]] constexpr state::RequestFailureCallback pick_transport_handler() noexcept {
		if constexpr (IsTransportErrHandler<std::decay_t<decltype(Third)>>::value) {
			return Third;
		}
		else if constexpr (IsTransportErrHandler<std::decay_t<decltype(Second)>>::value) {
			return Second;
		}
		else {
			return nullptr;
		}
	}

} // namespace licom::services

#endif
