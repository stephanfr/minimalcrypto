// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "crc32c.h"

namespace
{
    using namespace minimalcrypto;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Crc32cTests)
    {};
#pragma GCC diagnostic pop

    //  RFC 3720's examples, and the usual check value.

    TEST(Crc32cTests, PublishedChecksumsMatch)
    {
        const uint8_t digits[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

        CHECK_EQUAL(0u, crc32c().value());
        CHECK_EQUAL(0xE3069283u, crc32c().update(digits).value());
        CHECK_EQUAL(0x8A9136AAu, crc32c().update(hex("0000000000000000000000000000000000000000000000000000000000000000")).value());
        CHECK_EQUAL(0x62A8AB43u, crc32c().update(hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")).value());
        CHECK_EQUAL(0x46DD794Eu, crc32c().update(hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")).value());
        CHECK_EQUAL(0x113FDB5Cu, crc32c().update(hex("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")).value());
    }

    TEST(Crc32cTests, ThePiecesDataComesInDontMatter)
    {
        const hex data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

        for (size_t first = 0; first <= data.length(); first++)
        {
            crc32c checksum;

            checksum.update(byte_view(data).first(first));
            (void)checksum.value();
            CHECK_EQUAL(0x46DD794Eu, checksum.update(byte_view(data).subview(first)).value());
        }
    }
} // namespace
