// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "crc32c.h"
#include "hmac_sha256.h"
#include "random_stream.h"
#include "sha2.h"

namespace
{
    using namespace minimalcrypto;

    //  Software that counts what it is given.

    class counting_engine final : public sha256_engine
    {
    public:
        void hash_blocks(state_type &state, byte_view blocks) const noexcept override
        {
            calls_++;
            blocks_ += blocks.length() / sha256::BLOCK_SIZE;
            all_whole_ = all_whole_ && !blocks.empty() && ((blocks.length() % sha256::BLOCK_SIZE) == 0);
            software().hash_blocks(state, blocks);
        }

        mutable uint32_t calls_ = 0;
        mutable size_t blocks_ = 0;
        mutable bool all_whole_ = true;
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(EngineTests)
    {};
#pragma GCC diagnostic pop

    TEST(EngineTests, AProcessorWithoutTheInstructionsGetsSoftware)
    {
        POINTERS_EQUAL(&sha256_engine::software(), &sha256_engine::for_cpu({}));
        POINTERS_EQUAL(&crc32c_engine::software(), &crc32c_engine::for_cpu({}));
    }

    TEST(EngineTests, AHashGivesItsEngineWholeBlocks)
    {
        uint8_t message[300];
        random_stream(random_stream_seed({1})).fill(byte_region(message));

        for (size_t piece = 1; piece <= sizeof(message); piece++)
        {
            const counting_engine engine;
            sha256 hash(engine);

            for (size_t at = 0; at < sizeof(message); at += piece)
            {
                hash.update(byte_view(message).subview(at, piece));
            }

            CHECK_TRUE(hash.finish() == sha256().update(message).finish());
            CHECK_TRUE(engine.all_whole_);
            CHECK_EQUAL(5u, engine.blocks_);
        }
    }

    TEST(EngineTests, ALongMessageTakesOneCallAndThePadding)
    {
        const uint8_t message[64 * 100] = {};
        const counting_engine engine;

        (void)sha256(engine).update(message).finish();
        CHECK_EQUAL(2u, engine.calls_);
    }

    TEST(EngineTests, AFinishedHashKeepsItsEngine)
    {
        const counting_engine engine;
        sha256 hash(engine);

        (void)hash.finish();
        (void)hash.finish();
        CHECK_EQUAL(2u, engine.calls_);
    }

    TEST(EngineTests, HmacDoesAllItsHashingWithItsEngine)
    {
        const uint8_t key[hmac_sha256_key::SIZE] = {1};
        const counting_engine engine;

        CHECK_TRUE(hmac_sha256(hmac_sha256_key(key), engine).update(key).finish() == hmac_sha256(hmac_sha256_key(key)).update(key).finish());
        CHECK_EQUAL(4u, engine.blocks_);
    }
} // namespace
