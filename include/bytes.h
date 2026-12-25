// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <bytes>
#include <result>

#include "secrecy.h"

namespace minimalcrypto
{
    using minstd::byte_region;
    using minstd::byte_view;

    enum class bytes_result_code : uint32_t
    {
        SUCCESS = 0,
        WRONG_LENGTH,
    };

    //  A value anyone may see, such as a public key or a digest.  PURPOSE makes each kind a type of its own, which
    //      converts to no other.

    template <size_t LENGTH, typename PURPOSE>
    class public_bytes
    {
    public:
        static constexpr size_t SIZE = LENGTH;

        using array_type = minstd::array<uint8_t, SIZE>;
        using bytes_result = minstd::value_result<bytes_result_code, public_bytes>;

        constexpr explicit public_bytes(const array_type &bytes) noexcept
        {
            byte_region(bytes_).put(bytes);
        }

        constexpr explicit public_bytes(const uint8_t (&bytes)[SIZE]) noexcept
        {
            byte_region(bytes_).put(bytes);
        }

        static bytes_result from_bytes(byte_view bytes) noexcept
        {
            if (bytes.length() != SIZE)
            {
                return minstd::unexpected(bytes_result_code::WRONG_LENGTH);
            }

            return public_bytes(bytes);
        }

        constexpr const uint8_t *data() const noexcept
        {
            return bytes_.data();
        }

        constexpr size_t length() const noexcept
        {
            return SIZE;
        }

        constexpr byte_view view() const & noexcept
        {
            return byte_view(bytes_);
        }

        constexpr byte_view view() const && = delete;

        //  Takes as long wherever they differ, so a forger can't find an authentication tag a byte at a time.

        bool operator==(const public_bytes &other) const noexcept
        {
            uint32_t difference = 0;

            for (size_t i = 0; i < SIZE; i++)
            {
                difference |= static_cast<uint32_t>(bytes_[i] ^ other.bytes_[i]);
            }

            //  Whether they match is public, but not where they differ.

            bool same = opaque(difference) == 0;
            declassify(same);

            return same;
        }

    private:
        constexpr explicit public_bytes(byte_view bytes) noexcept
        {
            byte_region(bytes_).put(bytes);
        }

        //  Aligned, or the compiler calls memcpy to copy it, which EL2 and EL3 don't have.

        alignas(uint64_t) array_type bytes_;
    };
} // namespace minimalcrypto
