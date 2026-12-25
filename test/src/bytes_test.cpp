// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "bytes.h"

namespace
{
    using namespace minimalcrypto;

    constexpr uint8_t COUNTING[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};

    using test_bytes = public_bytes<4, struct test_purpose>;

    constexpr test_bytes BUILT_AT_COMPILE_TIME({1, 2, 3, 4});

    static_assert(BUILT_AT_COMPILE_TIME.view().be32(0) == 0x01020304);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(PublicBytesTests)
    {};
#pragma GCC diagnostic pop

    TEST(PublicBytesTests, OnlyTheRightLengthConverts)
    {
        CHECK_TRUE(test_bytes::from_bytes(byte_view(COUNTING).first(4)).has_value());

        for (const size_t length : {0, 3, 5, 9})
        {
            CHECK_EQUAL(static_cast<int>(bytes_result_code::WRONG_LENGTH),
                        static_cast<int>(test_bytes::from_bytes(byte_view(COUNTING).first(length)).result_code()));
        }
    }

    TEST(PublicBytesTests, ADifferenceInAnyBitIsSeen)
    {
        const test_bytes original({1, 2, 3, 4});

        CHECK_TRUE(original == test_bytes({1, 2, 3, 4}));

        for (size_t bit = 0; bit < 32; bit++)
        {
            uint8_t changed[4] = {1, 2, 3, 4};

            changed[bit / 8] ^= static_cast<uint8_t>(1 << (bit % 8));
            CHECK_FALSE(original == test_bytes(changed));
        }
    }
} // namespace
