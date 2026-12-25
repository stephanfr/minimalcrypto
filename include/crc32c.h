// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "bytes.h"
#include "cpu_features.h"

namespace minimalcrypto
{
    //  The CRC-32C (Castagnoli, as in iSCSI and ext4) of data in pieces of any size.  It finds accidental damage, but anyone can
    //      make data to match it: against that, see hmac_sha256.
    //
    //      const uint32_t checksum = crc32c(cpu).update(header).update(body).value();

    class crc32c
    {
    public:
        explicit crc32c(const cpu_features &cpu = {}) noexcept
            : use_hardware_(cpu.crc32_)
        {
        }

        crc32c &update(byte_view data) noexcept;

        //  Of everything so far.  More can follow.

        uint32_t value() const noexcept
        {
            return ~remainder_;
        }

    private:
        uint32_t remainder_ = 0xFFFFFFFFu;
        bool use_hardware_;
    };
} // namespace minimalcrypto
