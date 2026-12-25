// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "bytes.h"
#include "crc32c_engine.h"

namespace minimalcrypto
{
    //  The CRC-32C (Castagnoli, as in iSCSI and ext4) of data in pieces of any size.  It finds accidental damage, but anyone can
    //      make data to match it: against that, see hmac_sha256.
    //
    //      const uint32_t checksum = crc32c(engine).update(header).update(body).value();

    class crc32c
    {
    public:
        explicit crc32c(const crc32c_engine &engine = crc32c_engine::software()) noexcept
            : engine_(engine)
        {
        }

        crc32c &update(byte_view data) noexcept
        {
            remainder_ = engine_.divide(remainder_, data);

            return *this;
        }

        //  Of everything so far.  More can follow.

        uint32_t value() const noexcept
        {
            return ~remainder_;
        }

    private:
        const crc32c_engine &engine_;
        uint32_t remainder_ = 0xFFFFFFFFu;
    };
} // namespace minimalcrypto
