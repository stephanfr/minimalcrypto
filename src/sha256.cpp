// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "sha256_tables.h"
#include "sha2_template.h"

namespace minimalcrypto
{
    namespace
    {
        class software_engine final : public sha256_engine
        {
        public:
            constexpr software_engine() noexcept = default;

            void hash_blocks(state_type &state, byte_view blocks) const noexcept override
            {
                detail::sha2_hash_blocks<sha256_parameters>(state, blocks);
            }
        };

        constexpr software_engine SOFTWARE;
    } // namespace

    const sha256_engine &sha256_engine::software() noexcept
    {
        return SOFTWARE;
    }

    template class sha2<sha256_parameters>;
} // namespace minimalcrypto
