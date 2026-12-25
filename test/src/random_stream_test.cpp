// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "random_stream.h"

namespace
{
    using namespace minimalcrypto;

    constexpr char SEED[] = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    constexpr uint64_t STREAM = 0x0102030405060708ull;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RandomStreamTests)
    {};
#pragma GCC diagnostic pop

    //  These may never change: whoever stores a seed counts on getting the same numbers from it.

    TEST(RandomStreamTests, NumbersAreChaCha20sKeyStream)
    {
        //  RFC 8439's first block for a key of zeros, then what OpenSSL gives.

        uint8_t zeros[64];
        random_stream(from_hex<random_stream_seed>("0000000000000000000000000000000000000000000000000000000000000000")).fill(byte_region(zeros));
        CHECK_BYTES("76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586", zeros);

        uint8_t numbered[80];
        random_stream(from_hex<random_stream_seed>(SEED), STREAM).fill(byte_region(numbered));
        CHECK_BYTES("1546a1667684b1726ae6ebebd49af7c38eba7996ca85f9e2b6193eccad16bcb5646c3257d06d1e42b59c8f2e87c642afb7c4d52065c46de9d4a5dafe7e8fb9ccf049ade4ab39ea1864ab2acc737861b8", numbered);
    }

    TEST(RandomStreamTests, HowManyAreTakenAtATimeDoesntMatter)
    {
        uint8_t whole[300];
        random_stream(from_hex<random_stream_seed>(SEED), STREAM).fill(byte_region(whole));

        for (size_t piece = 1; piece < 150; piece++)
        {
            uint8_t pieces[sizeof(whole)];
            random_stream numbers(from_hex<random_stream_seed>(SEED), STREAM);

            for (size_t at = 0; at < sizeof(pieces); at += piece)
            {
                numbers.fill(byte_region(pieces).subregion(at, piece));
            }

            MEMCMP_EQUAL(whole, pieces, sizeof(whole));
        }

        random_stream words(from_hex<random_stream_seed>(SEED), STREAM);

        for (size_t at = 0; at + 8 <= sizeof(whole); at += 8)
        {
            CHECK_EQUAL(byte_view(whole).le64(at), words.next_uint64());
        }
    }

    TEST(RandomStreamTests, WhatWasInTheBytesDoesntMatter)
    {
        uint8_t bytes[] = {1, 2, 3, 4, 5, 6, 7, 8};

        random_stream(from_hex<random_stream_seed>(SEED)).fill(byte_region(bytes));
        CHECK_EQUAL(random_stream(from_hex<random_stream_seed>(SEED)).next_uint64(), byte_view(bytes).le64(0));
    }

    TEST(RandomStreamTests, EveryStreamIsDifferent)
    {
        const random_stream_seed seed = from_hex<random_stream_seed>(SEED);

        for (uint32_t bit = 0; bit < 64; bit++)
        {
            CHECK_FALSE(random_stream(seed).next_uint64() == random_stream(seed, 1ull << bit).next_uint64());
        }
    }
} // namespace
