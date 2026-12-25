<!--
 Copyright 2026 Stephan Friedl. All rights reserved.
 Use of this source code is governed by a BSD-style
 license that can be found in the LICENSE file.
-->

# minimalcrypto

The cryptography a small bare-metal system needs to check signed images, run an SSH server and address content by its hash, in
C++20 with no heap, exceptions, static state or C library.

| Header | What | Standard |
|---|---|---|
| `sha2.h` | SHA-256, SHA-512 | FIPS 180-4 |
| `hmac_sha256.h` | Authenticator from a shared key | RFC 2104 |
| `ed25519.h` | Verifying signatures | RFC 8032 |
| `ed25519_key_pair.h` | Signing | RFC 8032 |
| `x25519.h` | Key exchange | RFC 7748 |
| `chacha20.h` | Stream cipher | RFC 8439 |
| `poly1305.h` | One-time authenticator | RFC 8439 |
| `random_generator.h` | Random numbers from a seed | fast key erasure on ChaCha20 |
| `random_stream.h` | Repeatable random numbers, never for keys | ChaCha20's key stream, RFC 8439 |
| `crc32c.h` | Checksum against accidents, not forgery | CRC-32C (Castagnoli) |
| `sha256_engine.h`, `crc32c_engine.h` | Choosing hardware or software | |
| `cpu_features.h` | Which instructions the processor has | |
| `digest_format.h` | Printing digests with `minstd::format` | |

`minimalcrypto.h` includes them all but the last, which needs `minimalstdlib` linked in and must come before `<format>`.  What a protocol defines (packets, key derivation, key files) belongs to the protocol.

```cpp
const sha512::digest_type digest = sha512().update(header).update(body).finish();

if (!verify(user_key, message, signature)) { ... }

const ed25519_key_pair host_key = ed25519_key_pair::from_seed(seed);
const ed25519_key_pair::sign_result signature = host_key.sign(exchange_hash);

const x25519_private_key ephemeral(random);
const x25519_private_key::agree_result shared = ephemeral.agree(their_key);
```

## Hardware instructions

SHA-256 and CRC-32C can use the processor's own instructions.  A factory picks the fastest engine the processor has, once at
startup, and nothing after that asks which it is.  The library doesn't look at the processor itself, as reading the ID registers
traps at EL0: read `ID_AA64ISAR0_EL1` and pass on what it says.

```cpp
const cpu_features cpu = cpu_features::from_id_aa64isar0(isar0);

const sha256_engine &hashing = sha256_engine::for_cpu(cpu);
const crc32c_engine &checksums = crc32c_engine::for_cpu(cpu);

const sha256::digest_type digest = sha256(hashing).update(header).update(entry).finish();
const uint32_t checksum = crc32c(checksums).update(frame).value();
```

Engines are constants: they need no heap, and every core can use one at once.  A new one is a subclass and a case in `for_cpu()`.

`sha256()` and `crc32c()` use software.  The SHA-256 instructions need the FP/SIMD registers, which code at EL2 or EL3 may not
touch.  Only `sha256_engine::for_cpu()` brings them into a program, so code that never calls it can't use them by mistake, and
`make lib` checks that.

`test/target/hardware_agreement.h` compares the engines on random messages, and can run on a board.

## What the types do

- Each kind of key, digest, tag and signature is its own type, so swapped arguments don't compile.
- Every secret is a `secret_bytes`: it can't be copied, compared or passed as plain bytes, and wipes itself when destroyed.
  `expose()` is the one way to its bytes, and is easy to search for.
- `==` on public values takes the same time wherever they differ, so it is safe for a tag.
- Digests can also be sorted, used as a key in a map or a hash table, and printed: `{}` for all the hex, `{:.8}` for the start.
- Anything with `data()` and `length()` converts to a `byte_view`.

## What the caller must do

- **Seed `random_generator` from hardware.**  It can't tell a good seed from a bad one.
- **Never use a `poly1305` key twice,** nor a ChaCha20 key and nonce for two messages.
- **Hash an X25519 shared secret before using it as a key,** and treat a failed `agree()` as a hostile peer.
- **Put a sequence number in what `hmac_sha256` authenticates.**  An old message sent again still matches its tag.
- **Give each thread its own objects.**  They share nothing, so any number can work at once.

`verify()` takes a time that depends on its input, all of which is public.  It refuses keys of small order and any encoding
that isn't canonical, and uses the equation without the cofactor.

There is no protection against power analysis, or against an attacker who can read memory while a secret is in use.

## Building

`make lib` builds `lib/aarch64/libminimalcrypto.a` with `TOOLS` pointing at the directory holding the Arm toolchain, and
`make native` builds it for the host.  `minimalclib` and `minimalstdlib` are looked for next to this directory
(`MINIMALCLIB_DIR`, `MINIMALSTDLIB_DIR`); only their headers are used.

Boot code can link the archive for `verify()` alone.  `make lib` checks that this brings in no code that handles secrets, no
FP/SIMD code, no undefined symbol and no writable data.

## Tests

| Command | What it checks | Needs |
|---|---|---|
| `make test` | Published vectors, Project Wycheproof's cases, and misuse that must not compile | CppUTest |
| `make asan` | The same under the address and undefined-behaviour sanitizers | |
| `make soak` | The same with RFC 7748's million iterations | |
| `make coverage` | Which lines the tests run | |
| `make comparison` | Random inputs against OpenSSL (`ROUNDS`, `SEED`) | `libssl-dev` |
| `make secrets` | No branch or index depends on a secret, in the native build | `valgrind` |
| `make target-trace` | Known answers, hardware against software, and the same instructions whatever the secret, in the AArch64 build | `qemu-user` |

The test builds also check the bounds on intermediate values that the field arithmetic relies on.

The Wycheproof cases in `test/vectors` are generated by `tools/make_wycheproof_vectors.py` from
[Project Wycheproof](https://github.com/C2SP/wycheproof), under the Apache License 2.0.
