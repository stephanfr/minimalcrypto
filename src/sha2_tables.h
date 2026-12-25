// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "sha2.h"

namespace minimalcrypto
{
    namespace detail
    {
        //  A rotation by each of the first two, xored with a rotation, or in the message schedule a shift, by the third.

        struct sha2_amounts
        {
            uint32_t first_;
            uint32_t second_;
            uint32_t third_;
        };

        //  Specialized for each hash in the file that instantiates it, or in one that shares it.

        template <typename PARAMETERS>
        struct sha2_tables;
    } // namespace detail
} // namespace minimalcrypto
