#pragma once

#if LICOM_ENABLE_PARAM

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <type_traits>

#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/writer.hpp"
#include "licom/state/endpoints.hpp"
#include "licom/status.hpp"
#include "licom/types/base.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/writer.hpp"
#if LICOM_ENABLE_KEY_PERMISSIONS
#include "licom/security/permissions.hpp"
#endif

namespace licom::services {

	/** @brief Reserved endpoint ID for PARAM introspection */
	inline constexpr std::uint16_t kParamIntrospectionEndpointId = 0xFFFFu;

	/** @brief Wire metadata describing a single registered PARAM endpoint for 0xFFFF introspection.
	 */
	struct ParamDescriptor {
		types::EndpointId id{};
		std::string_view name{};
		helpers::Span<const std::uint8_t> type_spec{};
		bool read_only = false;
		bool non_volatile = false;
	};

	namespace detail {

		template <typename T> struct ParamSpec {
			static constexpr std::array<std::uint8_t, 1u> kBytes = {
				simpleargs::type_of_v<std::remove_cv_t<std::decay_t<T>>>.raw()
			};
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return helpers::Span<const std::uint8_t>(kBytes.data(), kBytes.size());
			}
		};

		template <> struct ParamSpec<std::string_view> {
			static constexpr std::array<std::uint8_t, 1u> kBytes = {
				simpleargs::Type::str().raw()
			};
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return helpers::Span<const std::uint8_t>(kBytes.data(), kBytes.size());
			}
		};

		template <typename T> struct IsStdArray : std::false_type {};
		template <typename T, std::size_t N>
		struct IsStdArray<std::array<T, N>> : std::true_type {};

		template <> struct ParamSpec<helpers::Span<const std::uint8_t>> {
			static constexpr std::array<std::uint8_t, 1u> kBytes = {
				simpleargs::Type::bytes().raw()
			};
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return helpers::Span<const std::uint8_t>(kBytes.data(), kBytes.size());
			}
		};

		template <typename T, std::size_t N> struct ParamSpec<std::array<T, N>> {
			static constexpr std::array<std::uint8_t, 4u> kBytes = {
				simpleargs::Type::array().raw(),
				simpleargs::type_of_v<std::remove_cv_t<T>>.raw(),
				static_cast<std::uint8_t>(N & 0xFFu),
				static_cast<std::uint8_t>((N >> 8u) & 0xFFu),
			};
			static constexpr helpers::Span<const std::uint8_t> span() noexcept {
				return helpers::Span<const std::uint8_t>(kBytes.data(), kBytes.size());
			}
		};

	template <typename T>
		[[nodiscard]] inline Status read_param_value(simpleargs::ArgsReader& r, T& out) {
			if constexpr (std::is_same_v<T, std::string_view>) {
				return r.read_str(out);
			}
			else if constexpr (std::is_same_v<T, helpers::Span<const std::uint8_t>>) {
				return r.read_bytes(out);
			}
			else if constexpr (IsStdArray<T>::value) {
				simpleargs::ArrayView view{};
				if (r.read_array(view) != Status::Ok || view.size() != out.size()) {
					return Status::BadValue;
				}
				for (std::size_t i = 0u; i < out.size(); ++i) {
					if (view.get(static_cast<std::uint16_t>(i), out[i]) != Status::Ok) {
						return Status::BadValue;
					}
				}
				return Status::Ok;
			}
			else {
				return r.read<T>(out);
			}
		}

		template <typename T>
		inline void write_param_value(simpleargs::ArgsWriter& w, const T& val) {
			using D = std::remove_cv_t<std::decay_t<T>>;
			if constexpr (std::is_same_v<D, std::string_view>) {
				w.put_str(val);
			}
			else if constexpr (std::is_same_v<D, helpers::Span<const std::uint8_t>>) {
				w.put_bytes(val);
			}
			else if constexpr (IsStdArray<D>::value) {
				w.put_array(helpers::Span<const typename D::value_type>(val.data(), val.size()));
			}
			else {
				w.put(val);
			}
		}

		template <auto VarPtr, auto VerifyFn = nullptr>
		inline types::ResponseStatus param_rw_thunk(helpers::Span<const std::uint8_t> payload,
		                                            helpers::Span<std::uint8_t> out_buf,
		                                            std::size_t& out_len, const RequestRxContext&) {
			using VarType = std::remove_cv_t<std::remove_pointer_t<decltype(VarPtr)>>;
			out_len = 0u;

			wire::Writer wire_out(out_buf.data(), out_buf.size());
			simpleargs::ArgsWriter writer(wire_out);

			// Read: empty request payload -> return current value.
			if (payload.empty()) {
				write_param_value(writer, *VarPtr);
				if (!writer.ok()) {
					out_len = 0u;
					return types::ResponseStatus::error();
				}
				out_len = wire_out.size();
				return types::ResponseStatus::ok();
			}

			// Write: decode exactly one value of VarType.
			if (simpleargs::ArgsReader::validate(payload) != Status::Ok) {
				return types::ResponseStatus::bad_args();
			}

			simpleargs::ArgsReader reader(payload);
			VarType next_val{};
			if (read_param_value(reader, next_val) != Status::Ok || !reader.at_end()) {
				return types::ResponseStatus::bad_args();
			}

			// Optional verification callback:
			//   bool verify(const T&) / bool verify(T) -> false returns BAD_ARGS
			//   std::string_view verify(const T&)      -> non-empty returns BAD_ARGS + STR message
			if constexpr (!std::is_same_v<std::decay_t<decltype(VerifyFn)>, std::nullptr_t>) {
				using Ret = decltype(VerifyFn(next_val));
				if constexpr (std::is_same_v<std::decay_t<Ret>, bool>) {
					if (!VerifyFn(next_val)) {
						return types::ResponseStatus::bad_args();
					}
				}
				else if constexpr (std::is_convertible_v<Ret, std::string_view>) {
					const std::string_view err = VerifyFn(next_val);
					if (!err.empty()) {
						writer.put_str(err);
						if (writer.ok()) {
							out_len = wire_out.size();
						}
						return types::ResponseStatus::bad_args();
					}
				}
			}

			*VarPtr = next_val;

			write_param_value(writer, *VarPtr);
			if (!writer.ok()) {
				out_len = 0u;
				return types::ResponseStatus::error();
			}
			out_len = wire_out.size();
			return types::ResponseStatus::ok();
		}

		template <auto VarPtr>
		inline types::ResponseStatus param_ro_thunk(helpers::Span<const std::uint8_t> payload,
		                                            helpers::Span<std::uint8_t> out_buf,
		                                            std::size_t& out_len, const RequestRxContext&) {
			out_len = 0u;
			if (!payload.empty()) {
				return types::ResponseStatus::bad_args();
			}

			wire::Writer wire_out(out_buf.data(), out_buf.size());
			simpleargs::ArgsWriter writer(wire_out);
			write_param_value(writer, *VarPtr);
			if (!writer.ok()) {
				out_len = 0u;
				return types::ResponseStatus::error();
			}
			out_len = wire_out.size();
			return types::ResponseStatus::ok();
		}

		template <auto VarPtr>
		constexpr ParamDescriptor make_param_descriptor(std::uint16_t id_val, std::string_view name,
		                                                bool read_only, bool non_volatile) {
			using VarType = std::remove_cv_t<std::remove_pointer_t<decltype(VarPtr)>>;
			return ParamDescriptor{
				types::EndpointId(id_val),
				name,
				ParamSpec<VarType>::span(),
				read_only,
				non_volatile,
			};
		}

		inline types::ResponseStatus
		param_introspect_handler(helpers::Span<const std::uint8_t> payload,
		                         helpers::Span<std::uint8_t> out_buf, std::size_t& out_len,
		                         const RequestRxContext& ctx) {
			out_len = 0u;
			const auto* table =
				static_cast<const helpers::Span<const ParamDescriptor>*>(ctx.user_ctx);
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
				const ParamDescriptor& d = (*table)[static_cast<std::size_t>(offset) + i];
				const std::size_t entry_size =
					simpleargs::encoded_size(simpleargs::Type::u16()) +
					simpleargs::encoded_size_str(d.name.size()) +
					simpleargs::encoded_size_bytes(d.type_spec.size()) +
					simpleargs::encoded_size(simpleargs::Type::bool_type()) +
					simpleargs::encoded_size(simpleargs::Type::bool_type());

				if (wire_out.size() + entry_size > out_buf.size()) {
					break; // Stop, paginate from offset + written.
				}

				writer.put<std::uint16_t>(d.id.raw());
				writer.put_str(d.name);
				writer.put_bytes(d.type_spec);
				writer.put<bool>(d.read_only);
				writer.put<bool>(d.non_volatile);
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

		struct ParamDef {
			state::EndpointEntry entry;
			ParamDescriptor desc;
		};

	} // namespace detail

} // namespace licom::services

#define LICOM_PARAM_EXPAND(x) x
#define LICOM_PARAM_PICK_2_3(_1, _2, _3, NAME, ...) NAME
#define LICOM_PARAM_PICK_3_4(_1, _2, _3, _4, NAME, ...) NAME

#define LICOM_PARAM_DEF_RW_2(id_val, var)                                                          \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_rw_thunk<(&var)>),         \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, false) \
	}
#define LICOM_PARAM_DEF_RW_3(id_val, var, perms)                                                   \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_rw_thunk<(&var)>, nullptr, \
		                              false, (perms)),                                             \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, false) \
	}

#define LICOM_PARAM_DEF_RW_V_3(id_val, var, verify_fn)                                             \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(                                                             \
			::licom::types::EndpointId(id_val),                                                    \
			&::licom::services::detail::param_rw_thunk<(&var), (verify_fn)>),                      \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, false) \
	}
#define LICOM_PARAM_DEF_RW_V_4(id_val, var, verify_fn, perms)                                      \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(                                                             \
			::licom::types::EndpointId(id_val),                                                    \
			&::licom::services::detail::param_rw_thunk<(&var), (verify_fn)>, nullptr, false,       \
			(perms)),                                                                              \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, false) \
	}

#define LICOM_PARAM_DEF_NV_2(id_val, var)                                                          \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_rw_thunk<(&var)>),         \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, true)  \
	}
#define LICOM_PARAM_DEF_NV_3(id_val, var, perms)                                                   \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_rw_thunk<(&var)>, nullptr, \
		                              false, (perms)),                                             \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, true)  \
	}

#define LICOM_PARAM_DEF_NV_V_3(id_val, var, verify_fn)                                             \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(                                                             \
			::licom::types::EndpointId(id_val),                                                    \
			&::licom::services::detail::param_rw_thunk<(&var), (verify_fn)>),                      \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, true)  \
	}
#define LICOM_PARAM_DEF_NV_V_4(id_val, var, verify_fn, perms)                                      \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(                                                             \
			::licom::types::EndpointId(id_val),                                                    \
			&::licom::services::detail::param_rw_thunk<(&var), (verify_fn)>, nullptr, false,       \
			(perms)),                                                                              \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, false, true)  \
	}

#define LICOM_PARAM_DEF_RO_2(id_val, var)                                                          \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_ro_thunk<(&var)>),         \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, true, false)  \
	}
#define LICOM_PARAM_DEF_RO_3(id_val, var, perms)                                                   \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_ro_thunk<(&var)>, nullptr, \
		                              false, (perms)),                                             \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, true, false)  \
	}

#define LICOM_PARAM_DEF_RO_NV_2(id_val, var)                                                       \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_ro_thunk<(&var)>),         \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, true, true)   \
	}
#define LICOM_PARAM_DEF_RO_NV_3(id_val, var, perms)                                                \
	::licom::services::detail::ParamDef {                                                          \
		::licom::state::make_endpoint(::licom::types::EndpointId(id_val),                          \
		                              &::licom::services::detail::param_ro_thunk<(&var)>, nullptr, \
		                              false, (perms)),                                             \
			::licom::services::detail::make_param_descriptor<(&var)>((id_val), #var, true, true)   \
	}

/**
 * @brief Declares a read-write volatile PARAM endpoint with auto-generated thunk and descriptor.
 * Uses the stringified identifier @p var as the parameter name.
 * @param id_val Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var    Target parameter variable.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_PARAM_ENDPOINT(...)                                                           \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_2_3(__VA_ARGS__, LICOM_PARAM_DEF_RW_3,                     \
	                                        LICOM_PARAM_DEF_RW_2)(__VA_ARGS__))

/**
 * @brief Declares a read-write volatile PARAM endpoint with a write verification callback.
 * @p verify_fn may return `bool` (`false` yields `RESPONSE(BAD_ARGS)`) or `std::string_view`
 * (non-empty yields `RESPONSE(BAD_ARGS)` with the string payload).
 * @param id_val    Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var       Target parameter variable.
 * @param verify_fn Verification callback invoked before updating @p var.
 * @param ...       Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_PARAM_ENDPOINT_V(...)                                                         \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_3_4(__VA_ARGS__, LICOM_PARAM_DEF_RW_V_4,                   \
	                                        LICOM_PARAM_DEF_RW_V_3)(__VA_ARGS__))

/**
 * @brief Declares a read-write non-volatile PARAM endpoint with auto-generated thunk and
 * descriptor.
 * @param id_val Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var    Target parameter variable.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_PARAM_ENDPOINT_NV(...)                                                        \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_2_3(__VA_ARGS__, LICOM_PARAM_DEF_NV_3,                     \
	                                        LICOM_PARAM_DEF_NV_2)(__VA_ARGS__))

/**
 * @brief Declares a read-write non-volatile PARAM endpoint with a write verification callback.
 * @param id_val    Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var       Target parameter variable.
 * @param verify_fn Verification callback invoked before updating @p var.
 * @param ...       Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_PARAM_ENDPOINT_NV_V(...)                                                      \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_3_4(__VA_ARGS__, LICOM_PARAM_DEF_NV_V_4,                   \
	                                        LICOM_PARAM_DEF_NV_V_3)(__VA_ARGS__))

/**
 * @brief Declares a read-only volatile PARAM endpoint. Write requests return
 * `RESPONSE(BAD_ARGS)`.
 * @param id_val Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var    Target parameter variable.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_READONLY_PARAM_ENDPOINT(...)                                                  \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_2_3(__VA_ARGS__, LICOM_PARAM_DEF_RO_3,                     \
	                                        LICOM_PARAM_DEF_RO_2)(__VA_ARGS__))

/**
 * @brief Declares a read-only non-volatile PARAM endpoint. Write requests return
 * `RESPONSE(BAD_ARGS)`.
 * @param id_val Endpoint ID (`0x0000`–`0xFFFE`).
 * @param var    Target parameter variable.
 * @param ...    Optional required_app_perms (`std::uint16_t`).
 */
#define LICOM_DEFINE_READONLY_PARAM_ENDPOINT_NV(...)                                               \
	LICOM_PARAM_EXPAND(LICOM_PARAM_PICK_2_3(__VA_ARGS__, LICOM_PARAM_DEF_RO_NV_3,                  \
	                                        LICOM_PARAM_DEF_RO_NV_2)(__VA_ARGS__))

/**
 * @brief Builds the PARAM endpoint table and the 0xFFFF introspection descriptor table, then
 * binds both onto @p node via set_param_endpoints().
 * @param node Target licom::Node instance.
 * @param ...  One or more LICOM_DEFINE_*PARAM_ENDPOINT*(...) items.
 */
#define LICOM_DEFINE_PARAM_ENDPOINTS(node, ...)                                                    \
	do {                                                                                           \
		static constexpr ::licom::services::detail::ParamDef licom_param_defs_[] = {               \
			__VA_ARGS__                                                                            \
		};                                                                                         \
		static constexpr std::size_t licom_param_count_ =                                          \
			sizeof(licom_param_defs_) / sizeof(licom_param_defs_[0]);                              \
		static constexpr auto licom_param_descs_ = []() constexpr {                                \
			std::array<::licom::services::ParamDescriptor, licom_param_count_> arr{};              \
			for (std::size_t i = 0u; i < licom_param_count_; ++i) {                                \
				arr[i] = licom_param_defs_[i].desc;                                                \
			}                                                                                      \
			return arr;                                                                            \
		}();                                                                                       \
		static constexpr ::licom::helpers::Span<const ::licom::services::ParamDescriptor>          \
			licom_param_desc_span_(licom_param_descs_.data(), licom_param_count_);                 \
		static constexpr auto licom_param_entries_ = []() constexpr {                              \
			std::array<::licom::state::EndpointEntry, licom_param_count_ + 1u> arr{};              \
			for (std::size_t i = 0u; i < licom_param_count_; ++i) {                                \
				arr[i] = licom_param_defs_[i].entry;                                               \
			}                                                                                      \
			arr[licom_param_count_] = ::licom::state::make_endpoint(                               \
				::licom::types::EndpointId(::licom::services::kParamIntrospectionEndpointId),      \
				&::licom::services::detail::param_introspect_handler,                              \
				const_cast<void*>(static_cast<const void*>(&licom_param_desc_span_)));             \
			return arr;                                                                            \
		}();                                                                                       \
		(node).set_param_endpoints(::licom::helpers::Span<const ::licom::state::EndpointEntry>(    \
			licom_param_entries_.data(), licom_param_entries_.size()));                            \
	} while (0)

/**
 * @brief Binds an empty PARAM endpoint table with only the 0xFFFF introspection endpoint onto @p
 * node.
 * @param node Target licom::Node instance.
 */
#define LICOM_DEFINE_PARAM_ENDPOINTS_EMPTY(node)                                                   \
	do {                                                                                           \
		static constexpr ::licom::helpers::Span<const ::licom::services::ParamDescriptor>          \
			licom_param_desc_span_{};                                                              \
		static constexpr ::licom::state::EndpointEntry licom_param_entries_[] = {                  \
			::licom::state::make_endpoint(                                                         \
				::licom::types::EndpointId(::licom::services::kParamIntrospectionEndpointId),      \
				&::licom::services::detail::param_introspect_handler,                              \
				const_cast<void*>(static_cast<const void*>(&licom_param_desc_span_))),             \
		};                                                                                         \
		(node).set_param_endpoints(::licom::helpers::Span<const ::licom::state::EndpointEntry>(    \
			licom_param_entries_, 1u));                                                            \
	} while (0)

#endif // LICOM_ENABLE_PARAM
