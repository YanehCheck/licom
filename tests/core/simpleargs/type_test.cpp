#include <cstdint>
#include <type_traits>

#include <gtest/gtest.h>

#include "licom/simpleargs/type.hpp"
#include "licom/simpleargs/value.hpp"

using namespace licom::simpleargs;

TEST(SimpleArgsType, HelpersAndSizes) {
	EXPECT_TRUE(Type::from_raw(0x00u).is_known());
	EXPECT_TRUE(Type::from_raw(0x0Fu).is_known());
	EXPECT_FALSE(Type::from_raw(0x10u).is_known());

	EXPECT_TRUE(Type::bool_type().is_valid_element());
	EXPECT_TRUE(Type::f64().is_valid_element());
	EXPECT_FALSE(Type::void_type().is_valid_element());
	EXPECT_FALSE(Type::str().is_valid_element());
	EXPECT_FALSE(Type::array().is_valid_element());

	EXPECT_EQ(Type::void_type().fixed_size(), 0u);
	EXPECT_EQ(Type::bool_type().fixed_size(), 1u);
	EXPECT_EQ(Type::u16().fixed_size(), 2u);
	EXPECT_EQ(Type::u32().fixed_size(), 4u);
	EXPECT_EQ(Type::u64().fixed_size(), 8u);
	EXPECT_EQ(Type::str().fixed_size(), 0u);

	EXPECT_EQ(type_of_v<bool>, Type::bool_type());
	EXPECT_EQ(type_of_v<std::uint64_t>, Type::u64());
	EXPECT_EQ(type_of_v<Half>, Type::f16());
	EXPECT_EQ(type_of_v<double>, Type::f64());
}

static_assert(Type::u64().fixed_size() == 8 && Type::f16().fixed_size() == 2 &&
              Type::bool_type().fixed_size() == 1);
static_assert(Type::f64().is_valid_element() && !Type::str().is_valid_element());
static_assert(!Type::void_type().is_valid_element() && !Type::array().is_valid_element());
static_assert(type_of_v<std::int32_t> == Type::i32() && type_of_v<double> == Type::f64());
static_assert(std::is_trivially_copyable_v<Value>);
