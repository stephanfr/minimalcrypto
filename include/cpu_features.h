// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

namespace minimalcrypto
{
    //  What the processor can do beyond every ARMv8-A one, as found by the caller: reading the ID registers traps at EL0.
    //      Every core the value is used on must have what it claims.  A default one claims nothing.
    //
    //      const cpu_features cpu = cpu_features::from_id_aa64isar0(isar0);        //  once, at startup
    //      const sha256::digest_type digest = sha256(cpu).update(entry).finish();

    struct cpu_features
    {
        bool sha256_ = false;
        bool crc32_ = false;

        //  From the value of ID_AA64ISAR0_EL1.

        static constexpr cpu_features from_id_aa64isar0(uint64_t value) noexcept
        {
            constexpr uint32_t SHA2_FIELD = 12;
            constexpr uint32_t CRC32_FIELD = 16;
            constexpr uint64_t FIELD_MASK = 0xF;

            return {.sha256_ = ((value >> SHA2_FIELD) & FIELD_MASK) != 0, .crc32_ = ((value >> CRC32_FIELD) & FIELD_MASK) != 0};
        }
    };
} // namespace minimalcrypto
