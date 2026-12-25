// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "sha256_engine.h"

#include "sha256_instructions.h"

namespace minimalcrypto
{
    const sha256_engine &sha256_engine::for_cpu([[maybe_unused]] const cpu_features &cpu) noexcept
    {
#if defined(__aarch64__)
        if (cpu.sha256_)
        {
            return detail::sha256_instructions();
        }
#endif

        return software();
    }
} // namespace minimalcrypto
