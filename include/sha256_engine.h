// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>

#include "bytes.h"
#include "cpu_features.h"

namespace minimalcrypto
{
    //  One way to do SHA-256's arithmetic.  for_cpu() is the one place it is chosen, once, at startup:
    //
    //      const sha256_engine &engine = sha256_engine::for_cpu(cpu);
    //      const sha256::digest_type digest = sha256(engine).update(entry).finish();
    //
    //      Engines are constants that last as long as the program, and any number of hashes can use one at once.

    class sha256_engine
    {
    public:
        using state_type = minstd::array<uint32_t, 8>;

        static const sha256_engine &software() noexcept;

        //  The fastest there is.  Some use the FP/SIMD registers, so code that may not touch those, as at EL2 and EL3, must stay
        //      with software(), which brings none of the others into a program.

        static const sha256_engine &for_cpu(const cpu_features &cpu) noexcept;

        sha256_engine(const sha256_engine &) = delete;
        sha256_engine &operator=(const sha256_engine &) = delete;

        //  Takes any number of whole 64-byte blocks, at any alignment.

        virtual void hash_blocks(state_type &state, byte_view blocks) const noexcept = 0;

    protected:
        constexpr sha256_engine() noexcept = default;
        ~sha256_engine() = default;
    };
} // namespace minimalcrypto
