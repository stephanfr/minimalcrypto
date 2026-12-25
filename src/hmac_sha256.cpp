// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "hmac_sha256.h"

namespace minimalcrypto
{
    namespace
    {
        void start(sha256 &hash, const hmac_sha256_key &key, uint8_t pad) noexcept
        {
            minstd::array<uint8_t, sha256::BLOCK_SIZE> block;

            for (uint8_t &byte : block)
            {
                byte = pad;
            }

            byte_region(block).exclusive_or(key.expose());
            hash.update(block);
            wipe(block);
        }
    } // namespace

    hmac_sha256::hmac_sha256(const hmac_sha256_key &key, const sha256_engine &engine) noexcept
        : inner_(engine),
          outer_(engine)
    {
        start(inner_, key, 0x36);
        start(outer_, key, 0x5C);
    }

    hmac_sha256 &hmac_sha256::update(byte_view data) noexcept
    {
        inner_.update(data);

        return *this;
    }

    hmac_sha256_tag hmac_sha256::finish() noexcept
    {
        const sha256::secret_digest_type digest = inner_.finish_secret();

        minstd::array<uint8_t, hmac_sha256_tag::SIZE> bytes;

        byte_region(bytes).put(outer_.update(digest.expose()).finish());

        return hmac_sha256_tag(bytes);
    }
} // namespace minimalcrypto
