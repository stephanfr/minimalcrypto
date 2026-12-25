// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "cpu_features.h"

namespace
{
    using namespace minimalcrypto;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(CpuFeaturesTests)
    {};
#pragma GCC diagnostic pop

    TEST(CpuFeaturesTests, NothingIsClaimedByDefault)
    {
        CHECK_FALSE(cpu_features{}.sha256_);
        CHECK_FALSE(cpu_features{}.crc32_);
    }

    TEST(CpuFeaturesTests, TheIdRegisterSaysWhatThereIs)
    {
        const cpu_features neither = cpu_features::from_id_aa64isar0(0xFFFFFFFFFFF00FFFull);
        const cpu_features crc32_only = cpu_features::from_id_aa64isar0(0x0000000000010000ull);
        const cpu_features cortex_a76 = cpu_features::from_id_aa64isar0(0x0000100010211120ull);
        const cpu_features sha512_too = cpu_features::from_id_aa64isar0(0x0000000000002000ull);

        CHECK_FALSE(neither.sha256_);
        CHECK_FALSE(neither.crc32_);
        CHECK_FALSE(crc32_only.sha256_);
        CHECK_TRUE(crc32_only.crc32_);
        CHECK_TRUE(cortex_a76.sha256_);
        CHECK_TRUE(cortex_a76.crc32_);
        CHECK_TRUE(sha512_too.sha256_);
        CHECK_FALSE(sha512_too.crc32_);
    }
} // namespace
