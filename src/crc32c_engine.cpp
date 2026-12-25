// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "crc32c_engine.h"

namespace minimalcrypto
{
#if defined(__aarch64__)
    namespace
    {
        class instruction_engine final : public crc32c_engine
        {
        public:
            constexpr instruction_engine() noexcept = default;

            [[gnu::target("+crc")]] uint32_t divide(uint32_t remainder, byte_view data) const noexcept override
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
        };

        constexpr instruction_engine INSTRUCTIONS;
    } // namespace
#endif

    const crc32c_engine &crc32c_engine::for_cpu([[maybe_unused]] const cpu_features &cpu) noexcept
    {
#if defined(__aarch64__)
        if (cpu.crc32_)
        {
            return INSTRUCTIONS;
        }
#endif

        return software();
    }
} // namespace minimalcrypto
