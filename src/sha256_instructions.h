// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "sha256_engine.h"

namespace minimalcrypto
{
    namespace detail
    {
        //  ARMv8's SHA-256 instructions, which work in the FP/SIMD registers.

        const sha256_engine &sha256_instructions() noexcept;
    } // namespace detail
} // namespace minimalcrypto
