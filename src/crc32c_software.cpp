// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "crc32c_engine.h"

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

        class software_engine final : public crc32c_engine
        {
        public:
            constexpr software_engine() noexcept = default;

            uint32_t divide(uint32_t remainder, byte_view data) const noexcept override
            {
                for (size_t i = 0; i < data.length(); i++)
                {
                    remainder = (remainder >> 8) ^ TABLE[(remainder ^ data[i]) & 0xFF];
                }

                return remainder;
            }
        };

        constexpr software_engine SOFTWARE;
    } // namespace

    const crc32c_engine &crc32c_engine::software() noexcept
    {
        return SOFTWARE;
    }
} // namespace minimalcrypto
