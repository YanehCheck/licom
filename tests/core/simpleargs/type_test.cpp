#if LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||           \
	LICOM_ENABLE_OTA


#include <cstdint>
#include <type_traits>

#include <gtest/gtest.h>

#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/value.hpp"

using namespace licom::simpleargs;

TEST(SimpleArgsType, FactoriesAndPredicates) {
	const Type t_default;
	EXPECT_EQ(t_default.raw(), 0x00u);
	EXPECT_EQ(t_default, Type::Tag::Void);
	EXPECT_TRUE(t_default.is_known());
	EXPECT_FALSE(t_default.is_valid_element());
	EXPECT_EQ(t_default.fixed_size(), 0u);

	EXPECT_EQ(Type::bool_type().fixed_size(), 1u);
	EXPECT_EQ(Type::u8().fixed_size(), 1u);
	EXPECT_EQ(Type::i8().fixed_size(), 1u);
	EXPECT_TRUE(Type::bool_type().is_valid_element());
	EXPECT_TRUE(Type::u8().is_valid_element());
	EXPECT_TRUE(Type::i8().is_valid_element());

	EXPECT_EQ(Type::u16().fixed_size(), 2u);
	EXPECT_EQ(Type::i16().fixed_size(), 2u);
	EXPECT_EQ(Type::f16().fixed_size(), 2u);

	EXPECT_EQ(Type::u32().fixed_size(), 4u);
	EXPECT_EQ(Type::i32().fixed_size(), 4u);
	EXPECT_EQ(Type::f32().fixed_size(), 4u);

	EXPECT_EQ(Type::u64().fixed_size(), 8u);
	EXPECT_EQ(Type::i64().fixed_size(), 8u);
	EXPECT_EQ(Type::f64().fixed_size(), 8u);
	EXPECT_TRUE(Type::f64().is_valid_element());

	EXPECT_EQ(Type::str().fixed_size(), 0u);
	EXPECT_EQ(Type::bytes().fixed_size(), 0u);
	EXPECT_EQ(Type::array().fixed_size(), 0u);
	EXPECT_FALSE(Type::str().is_valid_element());
	EXPECT_FALSE(Type::bytes().is_valid_element());
	EXPECT_FALSE(Type::array().is_valid_element());

	const Type reserved_tag = Type::from_raw(0x10u);
	EXPECT_EQ(reserved_tag.raw(), 0x10u);
	EXPECT_FALSE(reserved_tag.is_known());
	EXPECT_FALSE(reserved_tag.is_valid_element());
	EXPECT_EQ(reserved_tag.fixed_size(), 0u);
}

TEST(SimpleArgsType, TypeOfTraitsMatch) {
	EXPECT_EQ(type_of_v<bool>, Type::bool_type());
	EXPECT_EQ(type_of_v<std::uint8_t>, Type::u8());
	EXPECT_EQ(type_of_v<std::int8_t>, Type::i8());
	EXPECT_EQ(type_of_v<std::uint16_t>, Type::u16());
	EXPECT_EQ(type_of_v<std::int16_t>, Type::i16());
	EXPECT_EQ(type_of_v<std::uint32_t>, Type::u32());
	EXPECT_EQ(type_of_v<std::int32_t>, Type::i32());
	EXPECT_EQ(type_of_v<std::uint64_t>, Type::u64());
	EXPECT_EQ(type_of_v<std::int64_t>, Type::i64());
	EXPECT_EQ(type_of_v<Half>, Type::f16());
	EXPECT_EQ(type_of_v<float>, Type::f32());
	EXPECT_EQ(type_of_v<double>, Type::f64());
}


static_assert(Type::u64().fixed_size() == 8 && Type::f16().fixed_size() == 2 &&
              Type::bool_type().fixed_size() == 1);
static_assert(Type::f64().is_valid_element() && !Type::str().is_valid_element());
static_assert(!Type::void_type().is_valid_element() && !Type::array().is_valid_element());
static_assert(type_of_v<std::int32_t> == Type::i32() && type_of_v<double> == Type::f64());
static_assert(std::is_trivially_copyable_v<Value>);

#endif // LICOM_ENABLE_RPC || LICOM_ENABLE_PARAM || LICOM_ENABLE_DIAG || LICOM_ENABLE_LEASE ||
       // LICOM_ENABLE_OTA
