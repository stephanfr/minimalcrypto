// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "crc32c.h"

#include <array>

namespace minimalcrypto
{
    namespace
    {
        constexpr uint32_t REVERSED_POLYNOMIAL = 0x82F63B78u;

        //  What each value of a byte leaves in the remainder.

        constexpr minstd::array<uint32_t, 256> make_table() noexcept
        {
            minstd::array<uint32_t, 256> table{};

            for (uint32_t byte = 0; byte < 256; byte++)
            {
                uint32_t remainder = byte;

                for (uint32_t bit = 0; bit < 8; bit++)
                {
                    remainder = (remainder >> 1) ^ (((remainder & 1) != 0) ? REVERSED_POLYNOMIAL : 0);
                }

                table[byte] = remainder;
            }

            return table;
        }

        constexpr minstd::array<uint32_t, 256> TABLE = make_table();

        uint32_t update_in_software(uint32_t remainder, byte_view data) noexcept
        {
            for (size_t i = 0; i < data.length(); i++)
            {
                remainder = (remainder >> 8) ^ TABLE[(remainder ^ data[i]) & 0xFF];
            }

            return remainder;
        }

#if defined(__aarch64__)
        //  The instructions work in general registers, so this is as safe in an interrupt handler as the software is.

        [[gnu::target("+crc")]] uint32_t update_in_hardware(uint32_t remainder, byte_view data) noexcept
        {
            constexpr size_t WORD = sizeof(uint64_t);

            while (!data.empty() && ((reinterpret_cast<uintptr_t>(data.data()) % WORD) != 0))
            {
                remainder = __builtin_aarch64_crc32cb(remainder, data[0]);
                data = data.subview(1);
            }

            const size_t words = data.length() / WORD;

            for (size_t i = 0; i < words; i++)
            {
                uint64_t word;

                __builtin_memcpy(&word, __builtin_assume_aligned(data.data() + (i * WORD), WORD), WORD);
                remainder = __builtin_aarch64_crc32cx(remainder, word);
            }

            for (size_t i = words * WORD; i < data.length(); i++)
            {
                remainder = __builtin_aarch64_crc32cb(remainder, data[i]);
            }

            return remainder;
        }
#endif
    } // namespace

    crc32c &crc32c::update(byte_view data) noexcept
    {
#if defined(__aarch64__)
        if (use_hardware_)
        {
            remainder_ = update_in_hardware(remainder_, data);

            return *this;
        }
#endif

        remainder_ = update_in_software(remainder_, data);

        return *this;
    }
} // namespace minimalcrypto
