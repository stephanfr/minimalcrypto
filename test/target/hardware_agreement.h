// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "minimalcrypto.h"

namespace minimalcrypto
{
    //  Whether SHA-256 and CRC-32C come out the same from the processor's instructions as from software, for 'rounds' random
    //      messages at random alignments and in random pieces.  It needs nothing else, so it can run on a board too.

    inline bool hardware_agrees(const cpu_features &cpu, const random_stream_seed &seed, uint32_t rounds) noexcept
    {
        constexpr size_t MAX_OFFSET = 16;
        constexpr size_t MAX_LENGTH = 512;

        const sha256_engine &hash_engine = sha256_engine::for_cpu(cpu);
        const crc32c_engine &checksum_engine = crc32c_engine::for_cpu(cpu);

        alignas(MAX_OFFSET) uint8_t bytes[MAX_OFFSET + MAX_LENGTH];
        random_stream numbers(seed);

        for (uint32_t round = 0; round < rounds; round++)
        {
            numbers.fill(byte_region(bytes));

            const uint64_t choices = numbers.next_uint64();
            const size_t offset = choices % MAX_OFFSET;
            const size_t length = (choices >> 8) % (MAX_LENGTH + 1);
            const size_t piece = 1 + ((choices >> 24) % MAX_LENGTH);
            const byte_view message = byte_view(bytes).subview(offset, length);

            sha256 hash(hash_engine);
            crc32c checksum(checksum_engine);

            for (size_t at = 0; at < length; at += piece)
            {
                hash.update(message.subview(at, piece));
                checksum.update(message.subview(at, piece));
            }

            if (!(hash.finish() == sha256().update(message).finish()) || (checksum.value() != crc32c().update(message).value()))
            {
                return false;
            }
        }

        return true;
    }
} // namespace minimalcrypto
