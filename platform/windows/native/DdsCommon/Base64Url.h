// Base64Url.h
// base64url without padding, as used for credential ids and proofs.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dds {

inline std::string Base64UrlEncode(const uint8_t* data, size_t len)
{
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len * 4 + 2) / 3);
    for (size_t i = 0; i < len; i += 3)
    {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) n |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) n |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(table[(n >> 18) & 0x3F]);
        out.push_back(table[(n >> 12) & 0x3F]);
        if (i + 1 < len) out.push_back(table[(n >> 6) & 0x3F]);
        if (i + 2 < len) out.push_back(table[n & 0x3F]);
    }
    return out;
}

// Accepts both alphabets and optional '=' padding. Anything that is not
// base64 gives an empty result: a half-decoded credential id would silently
// match nothing.
inline std::vector<uint8_t> Base64UrlDecode(const std::string& input)
{
    size_t len = input.size();
    while (len > 0 && input[len - 1] == '=')
        --len;
    std::vector<uint8_t> out;
    if (len % 4 == 1)
        return out;
    out.reserve(len * 3 / 4);

    uint32_t acc  = 0;
    int      bits = 0;
    for (size_t i = 0; i < len; ++i)
    {
        const char c = input[i];
        uint32_t v;
        if (c >= 'A' && c <= 'Z')      v = static_cast<uint32_t>(c - 'A');
        else if (c >= 'a' && c <= 'z') v = static_cast<uint32_t>(c - 'a') + 26;
        else if (c >= '0' && c <= '9') v = static_cast<uint32_t>(c - '0') + 52;
        else if (c == '-' || c == '+') v = 62;
        else if (c == '_' || c == '/') v = 63;
        else return std::vector<uint8_t>();
        acc   = (acc << 6) | v;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

} // namespace dds
