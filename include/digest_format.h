// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <format_formatters>

#include "sha2.h"

//  Prints digests with minimalstdlib's format(), in lower-case hex: "{}" for all of it, "{:.8}" for the first 8 digits.
//
//      Include this before <format>, which only finds the formatters declared before it.  It is apart from the rest of the
//      library because it needs minimalstdlib's own library as well as its headers.

namespace FMT_FORMATTERS_NAMESPACE
{
    DECLARE_TYPE_FORMATTER(const ::minimalcrypto::sha256::digest_type &, Sha256DigestFormatter, DEFAULT_STRING_FORMAT)
    DECLARE_TYPE_FORMATTER(const ::minimalcrypto::sha512::digest_type &, Sha512DigestFormatter, DEFAULT_STRING_FORMAT)

    template <typename DIGEST>
    void AppendDigest(minstd::string &buffer, const DIGEST &digest, const arg_format_options &format_options)
    {
        constexpr char DIGITS[] = "0123456789abcdef";

        char text[2 * DIGEST::SIZE];

        for (size_t i = 0; i < DIGEST::SIZE; i++)
        {
            text[2 * i] = DIGITS[digest.view()[i] >> 4];
            text[(2 * i) + 1] = DIGITS[digest.view()[i] & 0xF];
        }

        FormattedStringAppend(buffer, text, sizeof(text), format_options);
    }

    template <>
    inline void Sha256DigestFormatter::AppendInternal(minstd::string &buffer, const arg_format_options &format_options) const
    {
        AppendDigest(buffer, value_, format_options);
    }

    template <>
    inline void Sha512DigestFormatter::AppendInternal(minstd::string &buffer, const arg_format_options &format_options) const
    {
        AppendDigest(buffer, value_, format_options);
    }
} // namespace FMT_FORMATTERS_NAMESPACE
