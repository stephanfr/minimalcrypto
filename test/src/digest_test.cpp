// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "digest_format.h"

#include <fixed_string>
#include <format>
#include <map>
#include <__memory_resource/monotonic_buffer_resource.h>
#include <__memory_resource/polymorphic_allocator.h>

//  What makes a digest a key in a map and a word in a log.

namespace
{
    using namespace minimalcrypto;

    constexpr char DIGEST[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    sha256::digest_type Digest(const char *text)
    {
        return from_hex<sha256::digest_type>(text);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(DigestTests)
    {};
#pragma GCC diagnostic pop

    TEST(DigestTests, OrderIsThatOfTheHex)
    {
        //  In order, and differing in the first byte, across a word and in the last byte.

        const sha256::digest_type digests[] = {
            Digest("0000000000000000000000000000000000000000000000000000000000000000"),
            Digest("00000000000000ff000000000000000000000000000000000000000000000000"),
            Digest("0000000000000100000000000000000000000000000000000000000000000000"),
            Digest("000000000000010000000000000000ff00000000000000000000000000000000"),
            Digest("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            Digest("8000000000000000000000000000000000000000000000000000000000000000"),
            Digest("8000000000000000000000000000000000000000000000000000000000000001"),
            Digest("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")};

        constexpr size_t COUNT = sizeof(digests) / sizeof(digests[0]);

        for (size_t i = 0; i < COUNT; i++)
        {
            for (size_t j = 0; j < COUNT; j++)
            {
                CHECK_EQUAL(i < j, digests[i] < digests[j]);
                CHECK_EQUAL(i <= j, digests[i] <= digests[j]);
                CHECK_EQUAL(i == j, digests[i] == digests[j]);
                CHECK_EQUAL(i >= j, digests[i] >= digests[j]);
                CHECK_EQUAL(i > j, digests[i] > digests[j]);
            }
        }
    }

    TEST(DigestTests, HashIsTheFirst8Bytes)
    {
        CHECK_EQUAL(0xeacf018fbf1678baull, minstd::hash<sha256::digest_type>()(Digest(DIGEST)));
        CHECK_EQUAL(0xeacf018fbf1678baull, minstd::hash<sha256::digest_type>()(Digest("ba7816bf8f01cfea000000000000000000000000000000000000000000000000")));

        const sha512::digest_type digest = sha512().finish();
        CHECK_EQUAL(digest.view().le64(0), minstd::hash<sha512::digest_type>()(digest));
    }

    TEST(DigestTests, WorksAsAKeyInAMap)
    {
        using digest_map = minstd::map<sha256::digest_type, uint32_t>;

        alignas(max_align_t) uint8_t storage[32 * 1024];
        minstd::pmr::monotonic_buffer_resource resource(storage, sizeof(storage), nullptr);
        minstd::pmr::polymorphic_allocator<digest_map::node_type> allocator(&resource);
        digest_map numbers(allocator);

        for (uint8_t i = 0; i < 100; i++)
        {
            CHECK_TRUE(minstd::get<1>(numbers.insert(sha256().update(byte_view(&i, 1)).finish(), i)));
        }

        for (uint8_t i = 0; i < 100; i++)
        {
            CHECK_TRUE(numbers.find(sha256().update(byte_view(&i, 1)).finish()) != numbers.end());
        }

        CHECK_TRUE(numbers.find(sha256().finish()) == numbers.end());
    }

    TEST(DigestTests, FormatsAsHexOfAnyLength)
    {
        minstd::fixed_string<200> text;

        STRCMP_EQUAL(DIGEST, minstd::format(text, "{}", Digest(DIGEST)).c_str());
        STRCMP_EQUAL("node ba7816bf, 7 entries", minstd::format(text, "node {:.8}, {} entries", Digest(DIGEST), 7u).c_str());
        STRCMP_EQUAL("cf83e1357eef", minstd::format(text, "{:.12}", sha512().finish()).c_str());
    }
} // namespace
