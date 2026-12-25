// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "sha2_tables.h"

namespace minimalcrypto
{
    namespace detail
    {
        template <typename WORD>
        constexpr WORD rotate_right(WORD value, uint32_t amount) noexcept
        {
            return static_cast<WORD>((value >> amount) | (value << ((8 * sizeof(WORD)) - amount)));
        }

        template <typename WORD>
        constexpr WORD rotations(WORD value, const sha2_amounts &by) noexcept
        {
            return rotate_right(value, by.first_) ^ rotate_right(value, by.second_) ^ rotate_right(value, by.third_);
        }

        template <typename WORD>
        constexpr WORD schedule(WORD value, const sha2_amounts &by) noexcept
        {
            return rotate_right(value, by.first_) ^ rotate_right(value, by.second_) ^ (value >> by.third_);
        }

        //  Any number of whole blocks.

        template <typename PARAMETERS, typename WORD>
        void sha2_hash_blocks(minstd::array<WORD, 8> &state, byte_view blocks) noexcept
        {
            using tables = sha2_tables<PARAMETERS>;

            constexpr size_t WORDS = 16;
            constexpr size_t BLOCK_SIZE = WORDS * sizeof(WORD);

            for (; blocks.length() >= BLOCK_SIZE; blocks = blocks.subview(BLOCK_SIZE))
            {
                const byte_view block = blocks.first(BLOCK_SIZE);
                minstd::array<WORD, WORDS> message;

                for (size_t i = 0; i < WORDS; i++)
                {
                    if constexpr (sizeof(WORD) == 8)
                    {
                        message[i] = block.be64(8 * i);
                    }
                    else
                    {
                        message[i] = block.be32(4 * i);
                    }
                }

                WORD a = state[0];
                WORD b = state[1];
                WORD c = state[2];
                WORD d = state[3];
                WORD e = state[4];
                WORD f = state[5];
                WORD g = state[6];
                WORD h = state[7];

                for (size_t round = 0; round < PARAMETERS::ROUNDS; round++)
                {
                    WORD &word = message[round % WORDS];

                    if (round >= WORDS)
                    {
                        word += schedule(message[(round - 15) % WORDS], tables::SMALL_SIGMA_0) + message[(round - 7) % WORDS] +
                                schedule(message[(round - 2) % WORDS], tables::SMALL_SIGMA_1);
                    }

                    const WORD first = h + rotations(e, tables::BIG_SIGMA_1) + ((e & f) ^ (~e & g)) + tables::ROUND_CONSTANTS[round] + word;
                    const WORD second = rotations(a, tables::BIG_SIGMA_0) + ((a & b) ^ (a & c) ^ (b & c));

                    h = g;
                    g = f;
                    f = e;
                    e = d + first;
                    d = c;
                    c = b;
                    b = a;
                    a = first + second;
                }

                state[0] += a;
                state[1] += b;
                state[2] += c;
                state[3] += d;
                state[4] += e;
                state[5] += f;
                state[6] += g;
                state[7] += h;

                wipe(message);
            }
        }
    } // namespace detail

    template <typename PARAMETERS>
    sha2<PARAMETERS>::sha2() noexcept
        : engine_(PARAMETERS::default_engine())
    {
        restart();
    }

    template <typename PARAMETERS>
    sha2<PARAMETERS>::~sha2()
    {
        wipe(state_);
        wipe(block_);
    }

    template <typename PARAMETERS>
    void sha2<PARAMETERS>::restart() noexcept
    {
        for (size_t i = 0; i < STATE_WORDS; i++)
        {
            state_[i] = detail::sha2_tables<PARAMETERS>::INITIAL_STATE[i];
        }

        length_ = 0;
        wipe(block_);
    }

    template <typename PARAMETERS>
    sha2<PARAMETERS> &sha2<PARAMETERS>::update(byte_view data) noexcept
    {
        const size_t held = length_ % BLOCK_SIZE;

        length_ += data.length();

        if (held != 0)
        {
            const size_t room = BLOCK_SIZE - held;

            byte_region(block_).subregion(held).put(data);

            if (data.length() < room)
            {
                return *this;
            }

            engine_.hash_blocks(state_, block_);
            data = data.subview(room);
        }

        const size_t whole = data.length() - (data.length() % BLOCK_SIZE);

        if (whole != 0)
        {
            engine_.hash_blocks(state_, data.first(whole));
        }

        byte_region(block_).put(data.subview(whole));

        return *this;
    }

    //  A one bit, zeros, and the message's length in bits, twice a word long.

    template <typename PARAMETERS>
    void sha2<PARAMETERS>::pad() noexcept
    {
        constexpr size_t LENGTH_OFFSET = BLOCK_SIZE - (2 * sizeof(word_type));

        size_t used = length_ % BLOCK_SIZE;

        block_[used++] = 0x80;

        if (used > LENGTH_OFFSET)
        {
            while (used < BLOCK_SIZE)
            {
                block_[used++] = 0;
            }

            engine_.hash_blocks(state_, block_);
            used = 0;
        }

        while (used < BLOCK_SIZE - sizeof(length_))
        {
            block_[used++] = 0;
        }

        //  Only SHA-512's length field reaches past 64 bits.

        if constexpr (sizeof(word_type) == 8)
        {
            block_[used - 1] = static_cast<uint8_t>(length_ >> 61);
        }

        for (uint32_t shift = 64; shift > 0; shift -= 8)
        {
            block_[used++] = static_cast<uint8_t>((length_ << 3) >> (shift - 8));
        }

        engine_.hash_blocks(state_, block_);
    }

    template <typename PARAMETERS>
    minstd::array<uint8_t, sha2<PARAMETERS>::DIGEST_SIZE> sha2<PARAMETERS>::digest_bytes() const noexcept
    {
        minstd::array<uint8_t, DIGEST_SIZE> bytes;

        for (size_t i = 0; i < DIGEST_SIZE; i++)
        {
            const size_t shift = 8 * (sizeof(word_type) - 1 - (i % sizeof(word_type)));

            bytes[i] = static_cast<uint8_t>(state_[i / sizeof(word_type)] >> shift);
        }

        return bytes;
    }

    template <typename PARAMETERS>
    typename sha2<PARAMETERS>::digest_type sha2<PARAMETERS>::finish() noexcept
    {
        pad();

        const digest_type digest(digest_bytes());

        restart();

        return digest;
    }

    template <typename PARAMETERS>
    typename sha2<PARAMETERS>::secret_digest_type sha2<PARAMETERS>::finish_secret() noexcept
    {
        pad();

        minstd::array<uint8_t, DIGEST_SIZE> bytes = digest_bytes();
        secret_digest_type digest(bytes);

        wipe(bytes);
        restart();

        return digest;
    }
} // namespace minimalcrypto
