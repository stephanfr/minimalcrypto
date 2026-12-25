// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "random_stream.h"

namespace minimalcrypto
{
    namespace
    {
        chacha20_key key_for(const random_stream_seed &seed) noexcept
        {
            minstd::array<uint8_t, chacha20_key::SIZE> bytes;

            byte_region(bytes).put(seed);

            return chacha20_key(bytes);
        }

        chacha20_nonce nonce_for(uint64_t stream) noexcept
        {
            minstd::array<uint8_t, chacha20_nonce::SIZE> bytes;

            for (size_t i = 0; i < bytes.size(); i++)
            {
                bytes[i] = (i < 4) ? 0 : static_cast<uint8_t>(stream >> (8 * (i - 4)));
            }

            return chacha20_nonce(bytes);
        }
    } // namespace

    random_stream::random_stream(const random_stream_seed &seed, uint64_t stream) noexcept
        : key_stream_(key_for(seed), nonce_for(stream))
    {
    }

    void random_stream::fill(byte_region bytes) noexcept
    {
        bytes.clear();
        key_stream_.apply(bytes);
    }

    uint64_t random_stream::next_uint64() noexcept
    {
        uint8_t bytes[sizeof(uint64_t)];

        fill(byte_region(bytes));

        return byte_view(bytes).le64(0);
    }
} // namespace minimalcrypto
