// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include "bytes.h"
#include "secret_bytes.h"
#include "sha2.h"
#include "sha256_engine.h"

namespace minimalcrypto
{
    //  A key of any other length is first hashed to this one.

    using hmac_sha256_key = secret_bytes<32, struct hmac_sha256_key_purpose>;
    using hmac_sha256_tag = public_bytes<32, struct hmac_sha256_tag_purpose>;

    //  The HMAC-SHA-256 (RFC 2104) of one message in pieces of any size.  A key can authenticate any number of messages:
    //
    //      if (hmac_sha256(key, engine).update(header).update(body).finish() == received_tag) { ... }
    //
    //      It shows that a holder of the key made the message, not when.  An old message sent again still matches, so put a
    //      sequence number in each.

    class hmac_sha256
    {
    public:
        explicit hmac_sha256(const hmac_sha256_key &key, const sha256_engine &engine = sha256_engine::software()) noexcept;

        hmac_sha256(const hmac_sha256 &) = delete;
        hmac_sha256 &operator=(const hmac_sha256 &) = delete;

        hmac_sha256 &update(byte_view data) noexcept;

        //  Leaves the authenticator spent.

        hmac_sha256_tag finish() noexcept;

    private:
        sha256 inner_;
        sha256 outer_;
    };
} // namespace minimalcrypto
