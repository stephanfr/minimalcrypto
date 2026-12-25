// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//  Built with flags of its own, as the rest of the library may not touch the FP/SIMD registers.

#if defined(__aarch64__)

#include "sha256_instructions.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wnarrowing"
#include <arm_neon.h>
#pragma GCC diagnostic pop

#include "sha256_tables.h"

namespace minimalcrypto
{
    namespace
    {
        constexpr size_t VECTOR_SIZE = 16;

        //  Loads and stores of bytes, which work at any alignment even where unaligned words trap.  GCC, told to expect that,
        //      would load a byte at a time.

        uint8x16_t load(const uint8_t *from) noexcept
        {
            uint8x16_t vector;

            __asm__("ld1 {%0.16b}, %1" : "=w"(vector) : "Q"(*reinterpret_cast<const uint8_t (*)[VECTOR_SIZE]>(from)));

            return vector;
        }

        uint32x4_t load(const uint32_t *from) noexcept
        {
            uint32x4_t vector;

            __asm__("ld1 {%0.4s}, %1" : "=w"(vector) : "Q"(*reinterpret_cast<const uint32_t (*)[4]>(from)));

            return vector;
        }

        void store(uint32_t *to, uint32x4_t vector) noexcept
        {
            __asm__("st1 {%1.4s}, %0" : "=Q"(*reinterpret_cast<uint32_t (*)[4]>(to)) : "w"(vector));
        }

        uint32x4_t load_big_endian(byte_view block, size_t vector) noexcept
        {
            return vreinterpretq_u32_u8(vrev32q_u8(load(block.data() + (VECTOR_SIZE * vector))));
        }

        class instruction_engine final : public sha256_engine
        {
        public:
            constexpr instruction_engine() noexcept = default;

            void hash_blocks(state_type &state, byte_view blocks) const noexcept override
            {
                constexpr size_t BLOCK_SIZE = 4 * VECTOR_SIZE;

                const uint32_t *const constants = detail::sha2_tables<sha256_parameters>::ROUND_CONSTANTS;

                uint32x4_t abcd = load(state.data());
                uint32x4_t efgh = load(state.data() + 4);

                for (; blocks.length() >= BLOCK_SIZE; blocks = blocks.subview(BLOCK_SIZE))
                {
                    const uint32x4_t abcd_before = abcd;
                    const uint32x4_t efgh_before = efgh;

                    //  The next 16 words of the message schedule, a group of 4 rounds using the first of them.

                    uint32x4_t words = load_big_endian(blocks, 0);
                    uint32x4_t words_4 = load_big_endian(blocks, 1);
                    uint32x4_t words_8 = load_big_endian(blocks, 2);
                    uint32x4_t words_12 = load_big_endian(blocks, 3);

#pragma GCC unroll 16
                    for (size_t round = 0; round < 64; round += 4)
                    {
                        const uint32x4_t input = vaddq_u32(words, load(constants + round));
                        const uint32x4_t abcd_now = abcd;

                        abcd = vsha256hq_u32(abcd, efgh, input);
                        efgh = vsha256h2q_u32(efgh, abcd_now, input);

                        if (round < 48)
                        {
                            const uint32x4_t words_16 = vsha256su1q_u32(vsha256su0q_u32(words, words_4), words_8, words_12);

                            words = words_4;
                            words_4 = words_8;
                            words_8 = words_12;
                            words_12 = words_16;
                        }
                        else
                        {
                            words = words_4;
                            words_4 = words_8;
                            words_8 = words_12;
                        }
                    }

                    abcd = vaddq_u32(abcd, abcd_before);
                    efgh = vaddq_u32(efgh, efgh_before);
                }

                store(state.data(), abcd);
                store(state.data() + 4, efgh);
            }
        };

        constexpr instruction_engine INSTRUCTIONS;
    } // namespace

    const sha256_engine &detail::sha256_instructions() noexcept
    {
        return INSTRUCTIONS;
    }
} // namespace minimalcrypto

#endif
