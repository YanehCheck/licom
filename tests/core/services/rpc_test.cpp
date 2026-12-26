#include <array>
#include <cstdint>
#include <string_view>
#include <tuple>

#include <gtest/gtest.h>

#include "licom/config.hpp"
#if LICOM_ENABLE_RPC
#include "licom/helpers/span.hpp"
#include "licom/rx_tx_context.hpp"
#include "licom/services/rpc.hpp"
#include "licom/simpleargs/reader.hpp"
#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/writer.hpp"
#include "licom/state/modifiers.hpp"
#include "licom/types/base.hpp"
#include "licom/types/priority.hpp"
#include "licom/types/reason.hpp"
#include "licom/wire/writer.hpp"
#endif

namespace {

#if LICOM_ENABLE_RPC
	using licom::RequestRxContext;
	using licom::ResponseOptions;
	using licom::Status;
	using licom::helpers::Span;
	using licom::services::RpcDescriptor;
	using licom::services::detail::make_rpc_descriptor;
	using licom::services::detail::rpc_introspect_handler;
	using licom::services::detail::rpc_thunk;
	using licom::simpleargs::ArgsReader;
	using licom::simpleargs::ArgsWriter;
	using licom::simpleargs::ArrayView;
	using licom::simpleargs::Half;
	using licom::simpleargs::Type;
	using licom::state::SectionModifiers;
	using licom::types::NodeId;
	using licom::types::Priority;
	using licom::types::ResponseStatus;
	using licom::wire::Writer;

	void fn_void() {}

	bool fn_bool(bool v) {
		return !v;
	}

	std::uint8_t fn_u8(std::uint8_t v) {
		return v;
	}

	std::int8_t fn_i8(std::int8_t v) {
		return v;
	}

	std::uint16_t fn_u16(std::uint16_t v) {
		return v;
	}

	std::int16_t fn_i16(std::int16_t v) {
		return v;
	}

	std::uint32_t fn_u32(std::uint32_t v) {
		return v;
	}

	std::int32_t fn_i32(std::int32_t v) {
		return v;
	}

	std::uint64_t fn_u64(std::uint64_t v) {
		return v;
	}

	std::int64_t fn_i64(std::int64_t v) {
		return v;
	}

	Half fn_half(Half v) {
		return v;
	}

	float fn_f32(float v) {
		return v;
	}

	double fn_f64(double v) {
		return v;
	}

	std::string_view fn_str(std::string_view s) {
		return s;
	}

	Span<const std::uint8_t> fn_bytes(Span<const std::uint8_t> b) {
		return b;
	}

	std::uint32_t fn_array_sum(ArrayView arr) {
		std::uint32_t sum = 0u;
		for (std::uint16_t i = 0u; i < arr.size(); ++i) {
			std::uint16_t v = 0u;
			if (arr.get<std::uint16_t>(i, v) == Status::Ok) {
				sum += v;
			}
		}
		return sum;
	}

	Span<const std::uint16_t> fn_array_ret() {
		static constexpr std::array<std::uint16_t, 3u> kVals{ 10u, 20u, 30u };
		return Span<const std::uint16_t>(kVals.data(), kVals.size());
	}

	Span<const std::uint16_t> fn_array_ret_empty() {
		return Span<const std::uint16_t>{};
	}

	std::tuple<float, bool> fn_tuple_ret(std::uint8_t ch) {
		return { static_cast<float>(ch) * 1.5f, (ch % 2u) == 0u };
	}

	std::int32_t fn_with_ctx(const RequestRxContext& ctx, std::int32_t delta) {
		ctx.reply_opts.prio = Priority(7u);
		const auto* base = static_cast<const std::int32_t*>(ctx.user_ctx);
		return (base != nullptr ? *base : 0) + static_cast<std::int32_t>(ctx.sender.raw()) + delta;
	}
#endif

} // namespace

#if LICOM_ENABLE_RPC
TEST(Rpc, VoidCall) {
	std::array<std::uint8_t, 16u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	EXPECT_EQ(rpc_thunk<&fn_void>(ctx, Span<const std::uint8_t>{},
	                              Span<std::uint8_t>(resp_buf.data(), resp_buf.size()), resp_len),
	          ResponseStatus::ok());
	EXPECT_EQ(resp_len, 0u);
}

TEST(Rpc, BoolType) {
	std::array<std::uint8_t, 16u> req_buf{};
	std::array<std::uint8_t, 16u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	for (const bool in : { false, true }) {
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<bool>(in);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_bool>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                              Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                              resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		bool out = in;
		ASSERT_EQ(r.read<bool>(out), Status::Ok);
		EXPECT_EQ(out, !in);
		EXPECT_TRUE(r.at_end());
	}
}

TEST(Rpc, IntegerTypes) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	auto check = [&](auto thunk, auto val) {
		using T = decltype(val);
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<T>(val);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(thunk(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                Span<std::uint8_t>(resp_buf.data(), resp_buf.size()), resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		T out{};
		ASSERT_EQ(r.read<T>(out), Status::Ok);
		EXPECT_EQ(out, val);
		EXPECT_TRUE(r.at_end());
	};

	check(&rpc_thunk<&fn_u8>, static_cast<std::uint8_t>(0u));
	check(&rpc_thunk<&fn_u8>, static_cast<std::uint8_t>(255u));
	check(&rpc_thunk<&fn_i8>, static_cast<std::int8_t>(-128));
	check(&rpc_thunk<&fn_i8>, static_cast<std::int8_t>(127));
	check(&rpc_thunk<&fn_u16>, static_cast<std::uint16_t>(0u));
	check(&rpc_thunk<&fn_u16>, static_cast<std::uint16_t>(65535u));
	check(&rpc_thunk<&fn_i16>, static_cast<std::int16_t>(-32768));
	check(&rpc_thunk<&fn_i16>, static_cast<std::int16_t>(32767));
	check(&rpc_thunk<&fn_u32>, static_cast<std::uint32_t>(0u));
	check(&rpc_thunk<&fn_u32>, static_cast<std::uint32_t>(0xDEADBEEFu));
	check(&rpc_thunk<&fn_i32>, static_cast<std::int32_t>(-123456));
	check(&rpc_thunk<&fn_i32>, static_cast<std::int32_t>(123456));
	check(&rpc_thunk<&fn_u64>, static_cast<std::uint64_t>(0u));
	check(&rpc_thunk<&fn_u64>, static_cast<std::uint64_t>(0x0123456789ABCDEFu));
	check(&rpc_thunk<&fn_i64>, static_cast<std::int64_t>(-9876543210LL));
	check(&rpc_thunk<&fn_i64>, static_cast<std::int64_t>(9876543210LL));
}

TEST(Rpc, FloatingPointTypes) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	{
		const Half in = Half::from_bits(0x3C00u);
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<Half>(in);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_half>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                              Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                              resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		Half out{};
		ASSERT_EQ(r.read<Half>(out), Status::Ok);
		EXPECT_EQ(out, in);
		EXPECT_TRUE(r.at_end());
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<float>(-3.25f);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_f32>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                             resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		float out = 0.0f;
		ASSERT_EQ(r.read<float>(out), Status::Ok);
		EXPECT_FLOAT_EQ(out, -3.25f);
		EXPECT_TRUE(r.at_end());
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<double>(3.141592653589793);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_f64>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                             resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		double out = 0.0;
		ASSERT_EQ(r.read<double>(out), Status::Ok);
		EXPECT_DOUBLE_EQ(out, 3.141592653589793);
		EXPECT_TRUE(r.at_end());
	}
}

TEST(Rpc, StringNonEmptyAndEmpty) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	for (const std::string_view in : { std::string_view{}, std::string_view("licom") }) {
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put_str(in);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_str>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                             resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::string_view out{};
		ASSERT_EQ(r.read_str(out), Status::Ok);
		EXPECT_EQ(out, in);
		EXPECT_TRUE(r.at_end());
	}
}

TEST(Rpc, BytesNonEmptyAndEmpty) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put_bytes(Span<const std::uint8_t>{});
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_bytes>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                               Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                               resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		Span<const std::uint8_t> out{};
		ASSERT_EQ(r.read_bytes(out), Status::Ok);
		EXPECT_TRUE(out.empty());
		EXPECT_TRUE(r.at_end());
	}

	{
		const std::array<std::uint8_t, 3u> raw{ 0xAAu, 0xBBu, 0xCCu };
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put_bytes(Span<const std::uint8_t>(raw.data(), raw.size()));
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_bytes>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                               Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                               resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		Span<const std::uint8_t> out{};
		ASSERT_EQ(r.read_bytes(out), Status::Ok);
		ASSERT_EQ(out.size(), 3u);
		EXPECT_EQ(out[0], 0xAAu);
		EXPECT_EQ(out[1], 0xBBu);
		EXPECT_EQ(out[2], 0xCCu);
		EXPECT_TRUE(r.at_end());
	}
}

TEST(Rpc, ArrayArgAndReturnNonEmptyAndEmpty) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put_array(Span<const std::uint16_t>{});
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_array_sum>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                   Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                   resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::uint32_t sum = 1u;
		ASSERT_EQ(r.read<std::uint32_t>(sum), Status::Ok);
		EXPECT_EQ(sum, 0u);
		EXPECT_TRUE(r.at_end());
	}

	{
		const std::array<std::uint16_t, 3u> elems{ 1u, 2u, 3u };
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put_array(Span<const std::uint16_t>(elems.data(), elems.size()));
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_array_sum>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                   Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                   resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::uint32_t sum = 0u;
		ASSERT_EQ(r.read<std::uint32_t>(sum), Status::Ok);
		EXPECT_EQ(sum, 6u);
		EXPECT_TRUE(r.at_end());
	}

	{
		EXPECT_EQ(rpc_thunk<&fn_array_ret_empty>(
					  ctx, Span<const std::uint8_t>{},
					  Span<std::uint8_t>(resp_buf.data(), resp_buf.size()), resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		ArrayView av{};
		ASSERT_EQ(r.read_array(av), Status::Ok);
		EXPECT_EQ(av.element_type(), Type::u16());
		EXPECT_EQ(av.size(), 0u);
		EXPECT_TRUE(r.at_end());
	}

	{
		EXPECT_EQ(rpc_thunk<&fn_array_ret>(ctx, Span<const std::uint8_t>{},
		                                   Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                   resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		ArrayView av{};
		ASSERT_EQ(r.read_array(av), Status::Ok);
		EXPECT_EQ(av.element_type(), Type::u16());
		ASSERT_EQ(av.size(), 3u);
		std::uint16_t v = 0u;
		ASSERT_EQ(av.get<std::uint16_t>(2u, v), Status::Ok);
		EXPECT_EQ(v, 30u);
		EXPECT_TRUE(r.at_end());
	}
}

TEST(Rpc, TupleReturn) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	Writer w(req_buf.data(), req_buf.size());
	ArgsWriter aw(w);
	aw.put<std::uint8_t>(4u);
	ASSERT_TRUE(aw.ok());

	EXPECT_EQ(rpc_thunk<&fn_tuple_ret>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
	                                   Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
	                                   resp_len),
	          ResponseStatus::ok());

	ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
	float f = 0.0f;
	bool b = false;
	ASSERT_EQ(r.read<float>(f), Status::Ok);
	ASSERT_EQ(r.read<bool>(b), Status::Ok);
	EXPECT_FLOAT_EQ(f, 6.0f);
	EXPECT_TRUE(b);
	EXPECT_TRUE(r.at_end());
}

TEST(Rpc, ContextAwareHandlerAndDescriptor) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	std::int32_t base = 100;
	const RequestRxContext ctx{ NodeId(5u), mods, reply_opts, &base };

	Writer w(req_buf.data(), req_buf.size());
	ArgsWriter aw(w);
	aw.put<std::int32_t>(7);
	ASSERT_TRUE(aw.ok());

	ASSERT_EQ(rpc_thunk<&fn_with_ctx>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
	                                  Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
	                                  resp_len),
	          ResponseStatus::ok());
	EXPECT_EQ(reply_opts.prio.raw(), 7u);

	ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
	std::int32_t out = 0;
	ASSERT_EQ(r.read<std::int32_t>(out), Status::Ok);
	EXPECT_EQ(out, 112);
	EXPECT_TRUE(r.at_end());

	constexpr RpcDescriptor desc = make_rpc_descriptor<&fn_with_ctx>(42u, "fn_with_ctx");
	EXPECT_EQ(desc.argc, 1u);
	ASSERT_EQ(desc.arg_spec.size(), 1u);
	EXPECT_EQ(desc.arg_spec[0], Type::i32().raw());
}

TEST(Rpc, RejectsMalformedSimpleArgs) {
	std::array<std::uint8_t, 16u> req_buf{ 0xFFu };
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 123u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	EXPECT_EQ(rpc_thunk<&fn_void>(ctx, Span<const std::uint8_t>(req_buf.data(), 1u),
	                              Span<std::uint8_t>(resp_buf.data(), resp_buf.size()), resp_len),
	          ResponseStatus::bad_args());
	EXPECT_EQ(resp_len, 0u);
}

TEST(Rpc, RejectsWrongArgTypeOrTooFewArgs) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 123u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint8_t>(42u);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_thunk<&fn_i32>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                             resp_len),
		          ResponseStatus::bad_args());
		EXPECT_EQ(resp_len, 0u);
	}

	{
		resp_len = 123u;
		EXPECT_EQ(rpc_thunk<&fn_i32>(ctx, Span<const std::uint8_t>{},
		                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                             resp_len),
		          ResponseStatus::bad_args());
		EXPECT_EQ(resp_len, 0u);
	}
}

TEST(Rpc, RejectsTrailingExtraArg) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 32u> resp_buf{};
	std::size_t resp_len = 123u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	Writer w(req_buf.data(), req_buf.size());
	ArgsWriter aw(w);
	aw.put<std::int32_t>(1);
	aw.put<std::int32_t>(2);
	ASSERT_TRUE(aw.ok());

	EXPECT_EQ(rpc_thunk<&fn_i32>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
	                             Span<std::uint8_t>(resp_buf.data(), resp_buf.size()), resp_len),
	          ResponseStatus::bad_args());
	EXPECT_EQ(resp_len, 0u);
}

TEST(Rpc, OutputBufferTooSmall) {
	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 2u> tiny_resp{};
	std::size_t resp_len = 123u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, nullptr };

	Writer w(req_buf.data(), req_buf.size());
	ArgsWriter aw(w);
	aw.put<std::int32_t>(1);
	ASSERT_TRUE(aw.ok());

	EXPECT_EQ(rpc_thunk<&fn_i32>(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
	                             Span<std::uint8_t>(tiny_resp.data(), tiny_resp.size()), resp_len),
	          ResponseStatus::error());
	EXPECT_EQ(resp_len, 0u);
}

TEST(Rpc, IntrospectEmptyTable) {
	const Span<const RpcDescriptor> empty{};
	void* user_ctx = const_cast<void*>(static_cast<const void*>(&empty));

	std::array<std::uint8_t, 64u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, user_ctx };

	ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>{},
	                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
	                                 resp_len),
	          ResponseStatus::ok());

	ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
	std::uint16_t total = 99u;
	std::uint16_t count = 99u;
	ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
	ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
	EXPECT_EQ(total, 0u);
	EXPECT_EQ(count, 0u);
	EXPECT_TRUE(r.at_end());
}

TEST(Rpc, IntrospectSingleFunction) {
	static constexpr std::array<RpcDescriptor, 1u> kDescs{
		make_rpc_descriptor<&fn_void>(10u, "fn_void"),
	};
	static const Span<const RpcDescriptor> kDescSpan(kDescs.data(), kDescs.size());
	void* user_ctx = const_cast<void*>(static_cast<const void*>(&kDescSpan));

	std::array<std::uint8_t, 64u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, user_ctx };

	ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>{},
	                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
	                                 resp_len),
	          ResponseStatus::ok());

	ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
	std::uint16_t total = 0u;
	std::uint16_t count = 0u;
	ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
	ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
	EXPECT_EQ(total, 1u);
	EXPECT_EQ(count, 1u);

	std::uint16_t id = 0u;
	std::string_view name{};
	std::uint8_t argc = 99u;
	std::uint8_t retc = 99u;
	Span<const std::uint8_t> arg_spec{};
	Span<const std::uint8_t> ret_spec{};

	ASSERT_EQ(r.read<std::uint16_t>(id), Status::Ok);
	ASSERT_EQ(r.read_str(name), Status::Ok);
	ASSERT_EQ(r.read<std::uint8_t>(argc), Status::Ok);
	ASSERT_EQ(r.read_bytes(arg_spec), Status::Ok);
	ASSERT_EQ(r.read<std::uint8_t>(retc), Status::Ok);
	ASSERT_EQ(r.read_bytes(ret_spec), Status::Ok);
	EXPECT_EQ(id, 10u);
	EXPECT_EQ(name, "fn_void");
	EXPECT_EQ(argc, 0u);
	EXPECT_TRUE(arg_spec.empty());
	EXPECT_EQ(retc, 0u);
	EXPECT_TRUE(ret_spec.empty());
	EXPECT_TRUE(r.at_end());
}

TEST(Rpc, IntrospectMultipleFunctionsAndDifferentSpecs) {
	static constexpr std::array<RpcDescriptor, 3u> kDescs{
		make_rpc_descriptor<&fn_str>(1u, "fn_str"),
		make_rpc_descriptor<&fn_tuple_ret>(2u, "fn_tuple_ret"),
		make_rpc_descriptor<&fn_array_sum>(3u, "fn_array_sum"),
	};
	static const Span<const RpcDescriptor> kDescSpan(kDescs.data(), kDescs.size());
	void* user_ctx = const_cast<void*>(static_cast<const void*>(&kDescSpan));

	std::array<std::uint8_t, 128u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, user_ctx };

	ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>{},
	                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
	                                 resp_len),
	          ResponseStatus::ok());

	ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
	std::uint16_t total = 0u;
	std::uint16_t count = 0u;
	ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
	ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
	EXPECT_EQ(total, 3u);
	EXPECT_EQ(count, 3u);

	auto read_desc = [&](std::uint16_t& id, std::string_view& name, std::uint8_t& argc,
	                     Span<const std::uint8_t>& arg_spec, std::uint8_t& retc,
	                     Span<const std::uint8_t>& ret_spec) {
		ASSERT_EQ(r.read<std::uint16_t>(id), Status::Ok);
		ASSERT_EQ(r.read_str(name), Status::Ok);
		ASSERT_EQ(r.read<std::uint8_t>(argc), Status::Ok);
		ASSERT_EQ(r.read_bytes(arg_spec), Status::Ok);
		ASSERT_EQ(r.read<std::uint8_t>(retc), Status::Ok);
		ASSERT_EQ(r.read_bytes(ret_spec), Status::Ok);
	};

	std::uint16_t id = 0u;
	std::string_view name{};
	std::uint8_t argc = 0u;
	std::uint8_t retc = 0u;
	Span<const std::uint8_t> arg_spec{};
	Span<const std::uint8_t> ret_spec{};

	read_desc(id, name, argc, arg_spec, retc, ret_spec);
	EXPECT_EQ(id, 1u);
	EXPECT_EQ(name, "fn_str");
	EXPECT_EQ(argc, 1u);
	ASSERT_EQ(arg_spec.size(), 1u);
	EXPECT_EQ(arg_spec[0], Type::str().raw());
	EXPECT_EQ(retc, 1u);
	ASSERT_EQ(ret_spec.size(), 1u);
	EXPECT_EQ(ret_spec[0], Type::str().raw());

	read_desc(id, name, argc, arg_spec, retc, ret_spec);
	EXPECT_EQ(id, 2u);
	EXPECT_EQ(name, "fn_tuple_ret");
	EXPECT_EQ(argc, 1u);
	ASSERT_EQ(arg_spec.size(), 1u);
	EXPECT_EQ(arg_spec[0], Type::u8().raw());
	EXPECT_EQ(retc, 2u);
	ASSERT_EQ(ret_spec.size(), 2u);
	EXPECT_EQ(ret_spec[0], Type::f32().raw());
	EXPECT_EQ(ret_spec[1], Type::bool_type().raw());

	read_desc(id, name, argc, arg_spec, retc, ret_spec);
	EXPECT_EQ(id, 3u);
	EXPECT_EQ(name, "fn_array_sum");
	EXPECT_EQ(argc, 1u);
	ASSERT_GE(arg_spec.size(), 1u);
	EXPECT_EQ(arg_spec[0], Type::array().raw());
	EXPECT_EQ(retc, 1u);
	ASSERT_EQ(ret_spec.size(), 1u);
	EXPECT_EQ(ret_spec[0], Type::u32().raw());
	EXPECT_TRUE(r.at_end());
}

TEST(Rpc, IntrospectPaginationAndArgs) {
	static constexpr std::array<RpcDescriptor, 3u> kDescs{
		make_rpc_descriptor<&fn_void>(1u, "a"),
		make_rpc_descriptor<&fn_i32>(2u, "b"),
		make_rpc_descriptor<&fn_bool>(3u, "c"),
	};
	static const Span<const RpcDescriptor> kDescSpan(kDescs.data(), kDescs.size());
	void* user_ctx = const_cast<void*>(static_cast<const void*>(&kDescSpan));

	std::array<std::uint8_t, 32u> req_buf{};
	std::array<std::uint8_t, 128u> resp_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, user_ctx };

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint16_t>(1u);
		ASSERT_TRUE(aw.ok());

		ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                 resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
		ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
		EXPECT_EQ(total, 3u);
		EXPECT_EQ(count, 2u);

		std::uint16_t id = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(id), Status::Ok);
		EXPECT_EQ(id, 2u);
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint16_t>(1u);
		aw.put<std::uint16_t>(1u);
		ASSERT_TRUE(aw.ok());

		ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                 resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
		ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
		EXPECT_EQ(total, 3u);
		EXPECT_EQ(count, 1u);

		std::uint16_t id = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(id), Status::Ok);
		EXPECT_EQ(id, 2u);
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint16_t>(10u);
		ASSERT_TRUE(aw.ok());

		ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                 resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(resp_buf.data(), resp_len));
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
		ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
		EXPECT_EQ(total, 3u);
		EXPECT_EQ(count, 0u);
		EXPECT_TRUE(r.at_end());
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint8_t>(0u);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                 resp_len),
		          ResponseStatus::bad_args());
		EXPECT_EQ(resp_len, 0u);
	}

	{
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint16_t>(0u);
		aw.put<std::uint16_t>(1u);
		aw.put<std::uint16_t>(2u);
		ASSERT_TRUE(aw.ok());

		EXPECT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(resp_buf.data(), resp_buf.size()),
		                                 resp_len),
		          ResponseStatus::bad_args());
		EXPECT_EQ(resp_len, 0u);
	}
}

TEST(Rpc, IntrospectForcedPaginationByMsgSize) {
	static constexpr std::array<RpcDescriptor, 3u> kDescs{
		make_rpc_descriptor<&fn_void>(1u, "first_fn"),
		make_rpc_descriptor<&fn_i32>(2u, "second_fn"),
		make_rpc_descriptor<&fn_bool>(3u, "third_fn"),
	};
	static const Span<const RpcDescriptor> kDescSpan(kDescs.data(), kDescs.size());
	void* user_ctx = const_cast<void*>(static_cast<const void*>(&kDescSpan));

	std::array<std::uint8_t, 40u> small_resp{};
	std::array<std::uint8_t, 16u> req_buf{};
	std::size_t resp_len = 0u;
	SectionModifiers mods{};
	ResponseOptions reply_opts{};
	const RequestRxContext ctx{ NodeId(1u), mods, reply_opts, user_ctx };

	std::uint16_t offset = 0u;
	std::uint16_t seen = 0u;

	while (offset < kDescs.size()) {
		Writer w(req_buf.data(), req_buf.size());
		ArgsWriter aw(w);
		aw.put<std::uint16_t>(offset);
		ASSERT_TRUE(aw.ok());

		ASSERT_EQ(rpc_introspect_handler(ctx, Span<const std::uint8_t>(req_buf.data(), w.size()),
		                                 Span<std::uint8_t>(small_resp.data(), small_resp.size()),
		                                 resp_len),
		          ResponseStatus::ok());

		ArgsReader r(Span<const std::uint8_t>(small_resp.data(), resp_len));
		std::uint16_t total = 0u;
		std::uint16_t count = 0u;
		ASSERT_EQ(r.read<std::uint16_t>(total), Status::Ok);
		ASSERT_EQ(r.read<std::uint16_t>(count), Status::Ok);
		EXPECT_EQ(total, 3u);
		ASSERT_EQ(count, 1u);

		std::uint16_t id = 0u;
		std::string_view name{};
		std::uint8_t argc = 0u;
		std::uint8_t retc = 0u;
		Span<const std::uint8_t> arg_spec{};
		Span<const std::uint8_t> ret_spec{};

		ASSERT_EQ(r.read<std::uint16_t>(id), Status::Ok);
		ASSERT_EQ(r.read_str(name), Status::Ok);
		ASSERT_EQ(r.read<std::uint8_t>(argc), Status::Ok);
		ASSERT_EQ(r.read_bytes(arg_spec), Status::Ok);
		ASSERT_EQ(r.read<std::uint8_t>(retc), Status::Ok);
		ASSERT_EQ(r.read_bytes(ret_spec), Status::Ok);
		EXPECT_EQ(id, static_cast<std::uint16_t>(offset + 1u));
		EXPECT_TRUE(r.at_end());

		offset = static_cast<std::uint16_t>(offset + count);
		++seen;
	}

	EXPECT_EQ(seen, 3u);
}
#endif
