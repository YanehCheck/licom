#pragma once

#if LICOM_ENABLE_RPC

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

#include "licom/services/typed_client.hpp"
#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/writer.hpp"
#include "licom/state/endpoints.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/writer.hpp"

namespace licom::services {

	/** @brief Reserved endpoint ID for RPC introspection */
	inline constexpr std::uint16_t kRpcIntrospectionEndpointId = 0xFFFFu;

	/** @brief Wire metadata describing a single registered RPC endpoint for 0xFFFF introspection.
	 */
	struct RpcDescriptor {
		types::EndpointId id{};
		std::string_view name{};
		helpers::Span<const std::uint8_t> arg_spec{};
		helpers::Span<const std::uint8_t> ret_spec{};
		std::uint8_t argc = 0u; ///< 0xFF denotes variadic.
		std::uint8_t retc = 0u;
	};

	namespace detail {
		template <typename T> struct RpcFnTraits;

		template <typename R, typename... Args> struct RpcFnTraits<R (*)(Args...)> {
			using Return = R;
			using ArgsTuple = std::tuple<std::decay_t<Args>...>;
			static constexpr bool kTakesContext = false;
			static constexpr std::size_t kArity = sizeof...(Args);
		};

		template <typename R, typename... Rest>
		struct RpcFnTraits<R (*)(const RequestRxContext&, Rest...)> {
			using Return = R;
			using ArgsTuple = std::tuple<std::decay_t<Rest>...>;
			static constexpr bool kTakesContext = true;
			static constexpr std::size_t kArity = sizeof...(Rest);
		};

		template <typename R, typename... Args>
		struct RpcFnTraits<R (*)(Args...) noexcept> : RpcFnTraits<R (*)(Args...)> {};

		template <typename R, typename... Rest>
		struct RpcFnTraits<R (*)(const RequestRxContext&, Rest...) noexcept>
			: RpcFnTraits<R (*)(const RequestRxContext&, Rest...)> {};

		template <typename R, typename... Args>
		struct RpcFnTraits<R (&)(Args...)> : RpcFnTraits<R (*)(Args...)> {};

		template <typename R, typename... Rest>
		struct RpcFnTraits<R (&)(const RequestRxContext&, Rest...)>
			: RpcFnTraits<R (*)(const RequestRxContext&, Rest...)> {};

		template <typename R, typename... Args>
		struct RpcFnTraits<R (&)(Args...) noexcept> : RpcFnTraits<R (*)(Args...)> {};

		template <typename R, typename... Rest>
		struct RpcFnTraits<R (&)(const RequestRxContext&, Rest...) noexcept>
			: RpcFnTraits<R (*)(const RequestRxContext&, Rest...)> {};

		template <typename T> struct IsConstByteSpan : std::false_type {};
		template <> struct IsConstByteSpan<helpers::Span<const std::uint8_t>> : std::true_type {};

		template <typename T> struct IsTuple : std::false_type {};
		template <typename... Ts> struct IsTuple<std::tuple<Ts...>> : std::true_type {};

		template <typename T> struct SpanElem;
		template <typename T> struct SpanElem<helpers::Span<T>> {
			using type = std::remove_cv_t<T>;
		};

		template <typename... Ts> struct RpcSpecArray {
			static constexpr std::size_t kSize = (rpc_spec_size<Ts>() + ... + 0u);
			static constexpr std::array<std::uint8_t, kSize == 0u ? 1u : kSize> kBytes = []() {
				std::array<std::uint8_t, kSize == 0u ? 1u : kSize> out{};
				std::size_t pos = 0u;
				((write_rpc_spec<Ts>(out.data() + pos), pos += rpc_spec_size<Ts>()), ...);
				return out;
			}();
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return helpers::Span<const std::uint8_t>(kBytes.data(), kSize);
			}
		};

		// Compile-time SimpleArgs wire type spec builder (for 0xFFFF introspection)
		template <typename T> constexpr std::uint8_t rpc_wire_tag() {
			using D = std::decay_t<T>;
			if constexpr (std::is_same_v<D, std::string_view>) {
				return simpleargs::Type::str().raw();
			}
			else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
				return simpleargs::Type::bytes().raw();
			}
			else if constexpr (std::is_same_v<D, simpleargs::ArrayView>) {
				return simpleargs::Type::array().raw();
			}
			else if constexpr (IsSpan<D>::value) {
				return simpleargs::Type::array().raw();
			}
			else {
				return simpleargs::type_of_v<D>.raw();
			}
		}

		template <typename Tuple> struct TupleTypeSpec;
		template <typename... Ts> struct TupleTypeSpec<std::tuple<Ts...>> {
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return RpcSpecArray<Ts...>::span();
			}
		};

		template <typename R>
		constexpr helpers::Span<const std::uint8_t> return_type_spec() noexcept {
			using D = std::decay_t<R>;
			if constexpr (std::is_void_v<D>) {
				return helpers::Span<const std::uint8_t>{};
			}
			else if constexpr (IsTuple<D>::value) {
				return TupleTypeSpec<D>::span();
			}
			else {
				return RpcSpecArray<D>::span();
			}
		}

		template <typename Ret> constexpr std::uint8_t return_type_count() {
			using D = std::decay_t<Ret>;
			if constexpr (std::is_void_v<D>) {
				return 0u;
			}
			else if constexpr (IsTuple<D>::value) {
				return static_cast<std::uint8_t>(std::tuple_size_v<D>);
			}
			else {
				return 1u;
			}
		}

		template <typename T>
		[[nodiscard]] inline Status read_rpc_arg(simpleargs::ArgsReader& r, T& out) {
			if constexpr (std::is_same_v<T, std::string_view>) {
				return r.read_str(out);
			}
			else if constexpr (std::is_same_v<T, helpers::Span<const std::uint8_t>>) {
				return r.read_bytes(out);
			}
			else if constexpr (std::is_same_v<T, simpleargs::ArrayView>) {
				return r.read_array(out);
			}
			else {
				return r.read<T>(out);
			}
		}

		template <typename Tuple, std::size_t... Is>
		[[nodiscard]] inline Status decode_rpc_args_impl(simpleargs::ArgsReader& r, Tuple& args,
		                                                 std::index_sequence<Is...>) {
			Status s = Status::Ok;
			(void) (((s = read_rpc_arg(r, std::get<Is>(args))) == Status::Ok) && ...);
			return s;
		}

		template <typename T> inline void write_rpc_ret(simpleargs::ArgsWriter& w, const T& val) {
			using D = std::decay_t<T>;
			if constexpr (std::is_same_v<D, std::string_view>) {
				w.put_str(val);
			}
			else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
				w.put_bytes(val);
			}
			else if constexpr (IsSpan<D>::value) {
				w.put_array(val);
			}
			else {
				w.put(val);
			}
		}

		template <typename... Ts, std::size_t... Is>
		inline void write_rpc_ret_tuple(simpleargs::ArgsWriter& w, const std::tuple<Ts...>& t,
		                                std::index_sequence<Is...>) {
			(write_rpc_ret(w, std::get<Is>(t)), ...);
		}

template <typename T> constexpr std::size_t rpc_spec_size() noexcept {
			using D = std::decay_t<T>;
			if constexpr (std::is_same_v<D, std::string_view> ||
			              std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
				return 1u;
			}
			else if constexpr (IsSpan<D>::value || std::is_same_v<D, simpleargs::ArrayView>) {
				return 4u; // [ARRAY (0x0F), elem_tag, K_lo, K_hi]
			}
			else {
				return 1u;
			}
		}

		template <typename T> constexpr void write_rpc_spec(std::uint8_t* dst) noexcept {
			using D = std::decay_t<T>;
			if constexpr (std::is_same_v<D, std::string_view>) {
				dst[0] = simpleargs::Type::str().raw();
			}
			else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
				dst[0] = simpleargs::Type::bytes().raw();
			}
			else if constexpr (IsSpan<D>::value) {
				using Elem = typename SpanElem<D>::type;
				dst[0] = simpleargs::Type::array().raw(); // 0x0F
				dst[1] = simpleargs::type_of_v<Elem>.raw();
				dst[2] = 0u; // K_lo = 0 (unbounded)
				dst[3] = 0u; // K_hi = 0
			}
			else if constexpr (std::is_same_v<D, simpleargs::ArrayView>) {
				dst[0] = simpleargs::Type::array().raw();     // 0x0F
				dst[1] = simpleargs::Type::void_type().raw(); // untyped / any elem
				dst[2] = 0u;
				dst[3] = 0u;
			}
			else {
				dst[0] = simpleargs::type_of_v<D>.raw();
			}
		}

		template <auto Fn, typename Tuple, std::size_t... Is>
		inline decltype(auto) invoke_rpc_fn(const RequestRxContext& ctx, Tuple&& args,
		                                    std::index_sequence<Is...>) {
			using Traits = RpcFnTraits<decltype(Fn)>;
			if constexpr (Traits::kTakesContext) {
				return Fn(ctx, std::get<Is>(std::forward<Tuple>(args))...);
			}
			else {
				return Fn(std::get<Is>(std::forward<Tuple>(args))...);
			}
		}

		template <auto Fn>
		inline types::ResponseStatus rpc_thunk(helpers::Span<const std::uint8_t> payload,
		                                       helpers::Span<std::uint8_t> out_buf,
		                                       std::size_t& out_len, const RequestRxContext& ctx) {
			out_len = 0u;
			if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
				return types::ResponseStatus::bad_args();
			}

			using Traits = RpcFnTraits<decltype(Fn)>;
			typename Traits::ArgsTuple args{};
			simpleargs::ArgsReader reader(payload);

			if (decode_rpc_args_impl(reader, args, std::make_index_sequence<Traits::kArity>{}) !=
			    Status::Ok) {
				return types::ResponseStatus::bad_args();
			}
			if (!reader.at_end()) {
				return types::ResponseStatus::bad_args();
			}

			wire::Writer wire_out(out_buf.data(), out_buf.size());
			simpleargs::ArgsWriter writer(wire_out);

			if constexpr (std::is_void_v<typename Traits::Return>) {
				invoke_rpc_fn<Fn>(ctx, std::move(args), std::make_index_sequence<Traits::kArity>{});
			}
			else if constexpr (IsTuple<typename Traits::Return>::value) {
				const auto ret = invoke_rpc_fn<Fn>(ctx, std::move(args),
				                                   std::make_index_sequence<Traits::kArity>{});
				write_rpc_ret_tuple(
					writer, ret,
					std::make_index_sequence<std::tuple_size_v<typename Traits::Return>>{});
			}
			else {
				const auto ret = invoke_rpc_fn<Fn>(ctx, std::move(args),
				                                   std::make_index_sequence<Traits::kArity>{});
				write_rpc_ret(writer, ret);
			}

			if (!writer.ok()) {
				out_len = 0u;
				return types::ResponseStatus::error();
			}
			out_len = wire_out.size();
			return types::ResponseStatus::ok();
		}

		template <auto Fn>
		inline types::ResponseStatus rpc_thunk_ctx(helpers::Span<const std::uint8_t> payload,
		                                           helpers::Span<std::uint8_t> out_buf,
		                                           std::size_t& out_len,
		                                           const RequestRxContext& ctx) {
			static_assert(RpcFnTraits<decltype(Fn)>::kTakesContext,
			              "LICOM_DEFINE_RPC_ENDPOINT_*_CTX requires a handler taking "
			              "const RequestRxContext& as its first parameter.");
			return rpc_thunk<Fn>(payload, out_buf, out_len, ctx);
		}

		template <auto Fn>
		constexpr RpcDescriptor make_rpc_descriptor(std::uint16_t id_val, std::string_view name) {
			using Traits = RpcFnTraits<decltype(Fn)>;
			return RpcDescriptor{
				types::EndpointId(id_val),
				name,
				TupleTypeSpec<typename Traits::ArgsTuple>::span(),
				return_type_spec<typename Traits::Return>(),
				static_cast<std::uint8_t>(Traits::kArity),
				return_type_count<typename Traits::Return>(),
			};
		}

		inline types::ResponseStatus
		rpc_introspect_handler(helpers::Span<const std::uint8_t> payload,
		                       helpers::Span<std::uint8_t> out_buf, std::size_t& out_len,
		                       const RequestRxContext& ctx) {
			out_len = 0u;
			const auto* table =
				static_cast<const helpers::Span<const RpcDescriptor>*>(ctx.user_ctx);
			if (table == nullptr) {
				return types::ResponseStatus::error();
			}

			if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
				return types::ResponseStatus::bad_args();
			}

			std::uint16_t offset = 0u;
			std::uint16_t max_entries = 0xFFFFu;
			simpleargs::ArgsReader reader(payload);
			if (!reader.at_end()) {
				if (reader.read<std::uint16_t>(offset) != Status::Ok) {
					return types::ResponseStatus::bad_args();
				}
				if (!reader.at_end()) {
					if (reader.read<std::uint16_t>(max_entries) != Status::Ok || !reader.at_end()) {
						return types::ResponseStatus::bad_args();
					}
				}
			}

			wire::Writer wire_out(out_buf.data(), out_buf.size());
			simpleargs::ArgsWriter writer(wire_out);

			const auto total = static_cast<std::uint16_t>(table->size());
			std::uint16_t avail = 0u;
			if (offset < total) {
				const std::uint16_t rem = static_cast<std::uint16_t>(total - offset);
				avail = (max_entries < rem) ? max_entries : rem;
			}

			// Header: (U16 total, U16 count) -> 6 bytes total (1+2 + 1+2).
			// Byte offset of count's u16 payload is 4.
			writer.put<std::uint16_t>(total);
			writer.put<std::uint16_t>(0u);
			if (!writer.ok()) {
				out_len = 0u;
				return types::ResponseStatus::error();
			}

			std::uint16_t written = 0u;
			for (std::uint16_t i = 0u; i < avail; ++i) {
				const RpcDescriptor& d = (*table)[static_cast<std::size_t>(offset) + i];
				const std::size_t entry_size = simpleargs::encoded_size(simpleargs::Type::u16()) +
				                               simpleargs::encoded_size_str(d.name.size()) +
				                               simpleargs::encoded_size(simpleargs::Type::u8()) +
				                               simpleargs::encoded_size_bytes(d.arg_spec.size()) +
				                               simpleargs::encoded_size(simpleargs::Type::u8()) +
				                               simpleargs::encoded_size_bytes(d.ret_spec.size());

				if (wire_out.size() + entry_size > out_buf.size()) {
					break; // Stop, paginate from offset + written.
				}

				writer.put<std::uint16_t>(d.id.raw());
				writer.put_str(d.name);
				writer.put<std::uint8_t>(d.argc);
				writer.put_bytes(d.arg_spec);
				writer.put<std::uint8_t>(d.retc);
				writer.put_bytes(d.ret_spec);
				if (!writer.ok()) {
					out_len = 0u;
					return types::ResponseStatus::error();
				}
				++written;
			}

			// Patch the u16 count value in little-endian at byte offset 4.
			out_buf[4] = static_cast<std::uint8_t>(written & 0xFFu);
			out_buf[5] = static_cast<std::uint8_t>((written >> 8u) & 0xFFu);

			out_len = wire_out.size();
			return types::ResponseStatus::ok();
		}

		struct RpcDef {
			state::EndpointEntry entry;
			RpcDescriptor desc;
		};

	} // namespace detail

} // namespace licom::services

#define LICOM_RPC_EXPAND(x) x
#define LICOM_RPC_PICK_2_3(_1, _2, _3, NAME, ...) NAME

#define LICOM_RPC_DEF_FAST_2(id_val, fn)                                                           \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk<(fn)>),                \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}
#define LICOM_RPC_DEF_FAST_3(id_val, fn, perms)                                                    \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk<(fn)>, nullptr, false, \
		                              (perms)),                                                    \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}

#define LICOM_RPC_DEF_SLOW_2(id_val, fn)                                                           \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk<(fn)>, nullptr, true), \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}
#define LICOM_RPC_DEF_SLOW_3(id_val, fn, perms)                                                    \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk<(fn)>, nullptr, true,  \
		                              (perms)),                                                    \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}

#define LICOM_RPC_DEF_FAST_CTX_2(id_val, fn)                                                       \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk_ctx<(fn)>),            \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}
#define LICOM_RPC_DEF_FAST_CTX_3(id_val, fn, perms)                                                \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk_ctx<(fn)>, nullptr,    \
		                              false, (perms)),                                             \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}

#define LICOM_RPC_DEF_SLOW_CTX_2(id_val, fn)                                                       \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk_ctx<(fn)>, nullptr,    \
		                              true),                                                       \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}
#define LICOM_RPC_DEF_SLOW_CTX_3(id_val, fn, perms)                                                \
	::licom::services::detail::RpcDef {                                                            \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::rpc_thunk_ctx<(fn)>, nullptr,    \
		                              true, (perms)),                                              \
			::licom::services::detail::make_rpc_descriptor<(fn)>((id_val), #fn)                    \
	}

/**
 * @brief Declares a fast RPC endpoint (piggybacked ACK/Response) with auto-generated thunk and
 * descriptor. Supports both plain `Fn(args...)` and `Fn(const RequestRxContext&, args...)`.
 * @param id_val Endpoint ID.
 * @param fn     RPC handler function pointer.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_RPC_ENDPOINT(...)                                                             \
	LICOM_RPC_EXPAND(                                                                              \
		LICOM_RPC_PICK_2_3(__VA_ARGS__, LICOM_RPC_DEF_FAST_3, LICOM_RPC_DEF_FAST_2)(__VA_ARGS__))

/**
 * @brief Declares a slow RPC endpoint (sends standalone ACK before dispatching @p fn) with
 * auto-generated thunk and descriptor. Useful for slower handlers or when ACK latency is critical.
 * Supports both plain `Fn(args...)` and `Fn(const RequestRxContext&, args...)`.
 * @param id_val Endpoint ID.
 * @param fn     RPC handler function pointer.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_RPC_ENDPOINT_SLOW(...)                                                        \
	LICOM_RPC_EXPAND(                                                                              \
		LICOM_RPC_PICK_2_3(__VA_ARGS__, LICOM_RPC_DEF_SLOW_3, LICOM_RPC_DEF_SLOW_2)(__VA_ARGS__))

/**
 * @brief Declares a fast RPC endpoint (piggybacked ACK/Response) whose handler takes
 * `const RequestRxContext&` as its first parameter (e.g., to inspect timing modifiers).
 * @param id_val Endpoint ID.
 * @param fn     RPC handler function pointer `Fn(const RequestRxContext&, args...)`.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_RPC_ENDPOINT_CTX(...)                                                         \
	LICOM_RPC_EXPAND(LICOM_RPC_PICK_2_3(__VA_ARGS__, LICOM_RPC_DEF_FAST_CTX_3,                     \
	                                    LICOM_RPC_DEF_FAST_CTX_2)(__VA_ARGS__))

/**
 * @brief Declares a slow RPC endpoint (sends standalone ACK before dispatching @p fn) whose
 * handler takes `const RequestRxContext&` as its first parameter.
 * @param id_val Endpoint ID.
 * @param fn     RPC handler function pointer `Fn(const RequestRxContext&, args...)`.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_RPC_ENDPOINT_SLOW_CTX(...)                                                    \
	LICOM_RPC_EXPAND(LICOM_RPC_PICK_2_3(__VA_ARGS__, LICOM_RPC_DEF_SLOW_CTX_3,                     \
	                                    LICOM_RPC_DEF_SLOW_CTX_2)(__VA_ARGS__))

/**
 * @brief Builds the RPC endpoint table and the 0xFFFF introspection descriptor table, then
 * binds both onto @p node via set_rpc_endpoints().
 * @param node Target licom::Node instance.
 * @param ...  One or more LICOM_DEFINE_RPC_ENDPOINT*(...) items.
 */
#define LICOM_DEFINE_RPC_ENDPOINTS(node, ...)                                                      \
	do {                                                                                           \
		static constexpr ::licom::services::detail::RpcDef licom_rpc_defs_[] = { __VA_ARGS__ };    \
		static constexpr std::size_t licom_rpc_count_ =                                            \
			sizeof(licom_rpc_defs_) / sizeof(licom_rpc_defs_[0]);                                  \
		static constexpr auto licom_rpc_descs_ = []() constexpr {                                  \
			std::array<::licom::services::RpcDescriptor, licom_rpc_count_> arr{};                  \
			for (std::size_t i = 0u; i < licom_rpc_count_; ++i) {                                  \
				arr[i] = licom_rpc_defs_[i].desc;                                                  \
			}                                                                                      \
			return arr;                                                                            \
		}();                                                                                       \
		static constexpr ::licom::helpers::Span<const ::licom::services::RpcDescriptor>            \
			licom_rpc_desc_span_(licom_rpc_descs_.data(), licom_rpc_count_);                       \
		static constexpr auto licom_rpc_entries_ = []() constexpr {                                \
			std::array<::licom::state::EndpointEntry, licom_rpc_count_ + 1u> arr{};                \
			for (std::size_t i = 0u; i < licom_rpc_count_; ++i) {                                  \
				arr[i] = licom_rpc_defs_[i].entry;                                                 \
			}                                                                                      \
			arr[licom_rpc_count_] = ::licom::state::make_endpoint(                                 \
				::licom::types::EndpointId(::licom::services::kRpcIntrospectionEndpointId),        \
				&::licom::services::detail::rpc_introspect_handler,                                \
				const_cast<void*>(static_cast<const void*>(&licom_rpc_desc_span_)));               \
			return arr;                                                                            \
		}();                                                                                       \
		(node).set_rpc_endpoints(::licom::helpers::Span<const ::licom::state::EndpointEntry>(      \
			licom_rpc_entries_.data(), licom_rpc_entries_.size()));                                \
	} while (0)

/**
 * @brief Binds an empty RPC endpoint table with only the 0xFFFF introspection endpoint onto @p
 * node.
 * @param node Target licom::Node instance.
 */
#define LICOM_DEFINE_RPC_ENDPOINTS_EMPTY(node)                                                     \
	do {                                                                                           \
		static constexpr ::licom::helpers::Span<const ::licom::services::RpcDescriptor>            \
			licom_rpc_desc_span_{};                                                                \
		static constexpr ::licom::state::EndpointEntry licom_rpc_entries_[] = {                    \
			::licom::state::make_endpoint(                                                         \
				::licom::types::EndpointId(::licom::services::kRpcIntrospectionEndpointId),        \
				&::licom::services::detail::rpc_introspect_handler,                                \
				const_cast<void*>(static_cast<const void*>(&licom_rpc_desc_span_))),               \
		};                                                                                         \
		(node).set_rpc_endpoints(                                                                  \
			::licom::helpers::Span<const ::licom::state::EndpointEntry>(licom_rpc_entries_, 1u));  \
	} while (0)

#endif // LICOM_ENABLE_RPC
