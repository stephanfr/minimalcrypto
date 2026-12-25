// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>

#include "bytes.h"

namespace minimalcrypto
{
    namespace detail
    {
        //  Any number of whole blocks, with the SHA-256 instructions of ARMv8.  It uses the FP/SIMD registers.

        void sha256_hash_blocks_in_hardware(minstd::array<uint32_t, 8> &state, byte_view blocks) noexcept;
    } // namespace detail
} // namespace minimalcrypto
