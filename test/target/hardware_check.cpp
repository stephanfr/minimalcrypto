// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//  Compares the processor's SHA-256 and CRC-32C instructions with the software.

#include "hardware_agreement.h"
#include "target_support.h"

namespace
{
    using namespace minimalcrypto;

    //  Linux and QEMU emulate this read for a program at EL0.

    uint64_t ReadIdAa64Isar0() noexcept
    {
        uint64_t value;

        __asm__("mrs %0, ID_AA64ISAR0_EL1" : "=r"(value));

        return value;
    }

    template <size_t SIZE>
    void Require(bool condition, const char (&what)[SIZE]) noexcept
    {
        if (!condition)
        {
            target::write("WRONG: ");
            target::write(what);
            target::write("\n");
            target::exit(1);
        }
    }
} // namespace

extern "C" [[noreturn]] void _start()
{
    const cpu_features cpu = cpu_features::from_id_aa64isar0(ReadIdAa64Isar0());

    Require(cpu.sha256_ && cpu.crc32_, "this processor lacks the instructions");

    Require(&sha256_engine::for_cpu(cpu) != &sha256_engine::software(), "SHA-256 stayed in software");
    Require(&crc32c_engine::for_cpu(cpu) != &crc32c_engine::software(), "CRC-32C stayed in software");
    Require(&sha256_engine::for_cpu({}) == &sha256_engine::software(), "SHA-256 used what wasn't there");
    Require(&crc32c_engine::for_cpu({}) == &crc32c_engine::software(), "CRC-32C used what wasn't there");

    const uint8_t digits[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

    Require(crc32c(crc32c_engine::for_cpu(cpu)).update(digits).value() == 0xE3069283u, "CRC-32C");
    Require(hardware_agrees(cpu, random_stream_seed({1}), 20000), "hardware and software differ");

    target::write("OK (hardware and software agree on 20000 messages)\n");
    target::exit(0);
}
