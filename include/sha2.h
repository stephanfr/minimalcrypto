// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <compare>
#include <functional>

#include "bytes.h"
#include "secret_bytes.h"
#include "sha256_engine.h"

namespace minimalcrypto
{
    struct sha256_parameters
    {
        using word_type = uint32_t;

        static constexpr size_t DIGEST_SIZE = 32;
        static constexpr size_t ROUNDS = 64;

        using engine_type = const sha256_engine &;

        static engine_type default_engine() noexcept
        {
            return sha256_engine::software();
        }
    };

    //  SHA-512 has only the one way, and makes no virtual call, as those go wrong in code that isn't yet at its linked address.

    struct sha512_arithmetic
    {
        void hash_blocks(minstd::array<uint64_t, 8> &state, byte_view blocks) const noexcept;
    };

    struct sha512_parameters
    {
        using word_type = uint64_t;

        static constexpr size_t DIGEST_SIZE = 64;
        static constexpr size_t ROUNDS = 80;

        using engine_type = sha512_arithmetic;

        static constexpr engine_type default_engine() noexcept
        {
            return {};
        }
    };

    //  SHA-2 (FIPS 180-4) of a message in pieces of any size:
    //
    //      const sha512::digest_type digest = sha512().update(header).update(body).finish();
    //
    //      It takes as long for any message of the same length, and wipes what it knows of it.
    //
    //      sha256() uses software, and sha256(engine) whatever sha256_engine::for_cpu() chose.

    template <typename PARAMETERS>
    class sha2
    {
    private:
        using word_type = typename PARAMETERS::word_type;

        static constexpr size_t STATE_WORDS = 8;
        static constexpr size_t BLOCK_WORDS = 16;

    public:
        static constexpr size_t BLOCK_SIZE = BLOCK_WORDS * sizeof(word_type);
        static constexpr size_t DIGEST_SIZE = PARAMETERS::DIGEST_SIZE;

        using digest_type = public_bytes<DIGEST_SIZE, sha2>;
        using secret_digest_type = secret_bytes<DIGEST_SIZE, sha2>;

        sha2() noexcept;

        explicit sha2(const sha256_engine &engine) noexcept
            requires minstd::same_as<PARAMETERS, sha256_parameters>
            : engine_(engine)
        {
            restart();
        }

        ~sha2();

        sha2(const sha2 &) = delete;
        sha2 &operator=(const sha2 &) = delete;

        sha2 &update(byte_view data) noexcept;

        //  Either one leaves the hash ready for another message.

        digest_type finish() noexcept;
        secret_digest_type finish_secret() noexcept;

    private:
        void restart() noexcept;
        void pad() noexcept;
        minstd::array<uint8_t, DIGEST_SIZE> digest_bytes() const noexcept;

        [[no_unique_address]] typename PARAMETERS::engine_type engine_;
        minstd::array<word_type, STATE_WORDS> state_;
        uint64_t length_;
        minstd::array<uint8_t, BLOCK_SIZE> block_;
    };

    using sha256 = sha2<sha256_parameters>;
    using sha512 = sha2<sha512_parameters>;

    extern template class sha2<sha256_parameters>;
    extern template class sha2<sha512_parameters>;

    //  Digests sort as their hex does.  Unlike ==, this takes a time that depends on them.

    template <size_t LENGTH, typename PARAMETERS>
    constexpr minstd::strong_ordering operator<=>(const public_bytes<LENGTH, sha2<PARAMETERS>> &a, const public_bytes<LENGTH, sha2<PARAMETERS>> &b) noexcept
    {
        for (size_t i = 0; i < LENGTH; i += sizeof(uint64_t))
        {
            const uint64_t word_a = a.view().be64(i);
            const uint64_t word_b = b.view().be64(i);

            if (word_a != word_b)
            {
                return (word_a < word_b) ? minstd::strong_ordering::less : minstd::strong_ordering::greater;
            }
        }

        return minstd::strong_ordering::equal;
    }
} // namespace minimalcrypto

//  A digest's bytes are already evenly spread.

template <size_t LENGTH, typename PARAMETERS>
struct minstd::hash<minimalcrypto::public_bytes<LENGTH, minimalcrypto::sha2<PARAMETERS>>>
{
    size_t operator()(const minimalcrypto::public_bytes<LENGTH, minimalcrypto::sha2<PARAMETERS>> &digest) const noexcept
    {
        return digest.view().le64(0);
    }
};
