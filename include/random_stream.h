// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "bytes.h"
#include "chacha20.h"

namespace minimalcrypto
{
    using random_stream_seed = public_bytes<32, struct random_stream_seed_purpose>;

    //  Random numbers to be repeated exactly, on any machine and by any version of this library, for simulations and tests:
    //
    //      random_stream numbers(seed, lane);
    //
    //      They are ChaCha20's key stream (RFC 8439), with the seed as the key, a nonce of 4 zeros and then the stream's number,
    //      little-endian, and the block counter starting at 0.  Streams of one seed are independent, and each is 256 GB long.
    //
    //      Never for keys: the seed is no secret.  See random_generator.

    class random_stream
    {
    public:
        explicit random_stream(const random_stream_seed &seed, uint64_t stream = 0) noexcept;

        //  The next bytes of the stream, however many are taken at a time.

        void fill(byte_region bytes) noexcept;

        //  The next 8 bytes, little-endian.

        uint64_t next_uint64() noexcept;

    private:
        chacha20 key_stream_;
    };
} // namespace minimalcrypto
