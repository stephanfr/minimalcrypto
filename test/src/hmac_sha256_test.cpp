// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "hmac_sha256.h"

namespace
{
    using namespace minimalcrypto;

    byte_view Text(const char *text)
    {
        return byte_view(reinterpret_cast<const uint8_t *>(text), __builtin_strlen(text));
    }

    //  HMAC pads a short key with zeros, so one is the same as this.

    hmac_sha256_key PaddedKey(const char *text)
    {
        uint8_t bytes[hmac_sha256_key::SIZE] = {};

        byte_region(bytes).put(hex(text));

        return hmac_sha256_key(bytes);
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(HmacSha256Tests)
    {};
#pragma GCC diagnostic pop

    //  RFC 4231's.

    TEST(HmacSha256Tests, PublishedTagsMatch)
    {
        uint8_t dd[50];
        uint8_t cd[50];
        uint8_t aa[131];

        __builtin_memset(dd, 0xDD, sizeof(dd));
        __builtin_memset(cd, 0xCD, sizeof(cd));
        __builtin_memset(aa, 0xAA, sizeof(aa));

        CHECK_BYTES("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                    hmac_sha256(PaddedKey("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")).update(Text("Hi There")).finish());
        CHECK_BYTES("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                    hmac_sha256(PaddedKey("4a656665")).update(Text("what do ya want ")).update(Text("for nothing?")).finish());
        CHECK_BYTES("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                    hmac_sha256(PaddedKey("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).update(dd).finish());
        CHECK_BYTES("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                    hmac_sha256(PaddedKey("0102030405060708090a0b0c0d0e0f10111213141516171819")).update(cd).finish());

        //  A key longer than a block is hashed.

        const sha256::secret_digest_type hashed = sha256().update(aa).finish_secret();

        CHECK_BYTES("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                    hmac_sha256(hmac_sha256_key(hashed)).update(Text("Test Using Larger Than Block-Size Key - Hash Key First")).finish());
    }

    TEST(HmacSha256Tests, TagsDependOnTheKeyAndTheMessage)
    {
        const hmac_sha256_key key = PaddedKey("01");
        const hmac_sha256_key other = PaddedKey("02");
        const hmac_sha256_tag tag = hmac_sha256(key).update(Text("message 1")).finish();

        CHECK_TRUE(tag == hmac_sha256(key).update(Text("message 1")).finish());
        CHECK_FALSE(tag == hmac_sha256(key).update(Text("message 2")).finish());
        CHECK_FALSE(tag == hmac_sha256(other).update(Text("message 1")).finish());
    }
} // namespace
