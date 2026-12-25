// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "bytes.h"
#include "cpu_features.h"

namespace minimalcrypto
{
    //  One way to do CRC-32C's arithmetic, chosen as a sha256_engine is.  None uses the FP/SIMD registers.

    class crc32c_engine
    {
    public:
        static const crc32c_engine &software() noexcept;
        static const crc32c_engine &for_cpu(const cpu_features &cpu) noexcept;

        crc32c_engine(const crc32c_engine &) = delete;
        crc32c_engine &operator=(const crc32c_engine &) = delete;

        //  What 'data' makes of the remainder so far.

        virtual uint32_t divide(uint32_t remainder, byte_view data) const noexcept = 0;

    protected:
        constexpr crc32c_engine() noexcept = default;
        ~crc32c_engine() = default;
    };
} // namespace minimalcrypto
