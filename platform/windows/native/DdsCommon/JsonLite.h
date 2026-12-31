// JsonLite.h
// Readers for the flat JSON objects dds-node returns, and the quoting for those
// it is sent. No external library, no Windows dependency.

#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "TextUtil.h"

namespace dds {

namespace detail {

inline bool ReadHex4(const std::string& s, size_t pos, uint32_t& value)
{
    if (pos + 4 > s.size())
        return false;
    value = 0;
    for (size_t i = 0; i < 4; ++i)
    {
        const char c = s[pos + i];
        value <<= 4;
        if (c >= '0' && c <= '9')      value |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') value |= static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') value |= static_cast<uint32_t>(c - 'A' + 10);
        else return false;
    }
    return true;
}

} // namespace detail

// The text between the quotes of a JSON string. Everything that is not a
// constant of this program goes through it: an ID with a quote could otherwise
// add a field of its own to a request that an administrator signs.
inline std::string EscapeJson(const std::string& s)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s)
    {
        const unsigned char u = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\')
        {
            out += '\\';
            out += c;
        }
        else if (u < 0x20)
        {
            out += "\\u00";
            out += kHex[u >> 4];
            out += kHex[u & 0xF];
        }
        else
        {
            out += c;
        }
    }
    return out;
}

// Reads the JSON string that starts right after its opening quote at `pos`.
// Leaves `pos` on the closing quote (or at the end of the text).
inline std::string ReadJsonString(const std::string& json, size_t& pos)
{
    std::string out;
    while (pos < json.size() && json[pos] != '"')
    {
        if (json[pos] == '\\' && pos + 1 < json.size())
        {
            ++pos;
            switch (json[pos])
            {
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'u':
            {
                uint32_t cp = 0;
                if (!detail::ReadHex4(json, pos + 1, cp))
                {
                    out += '?';
                    break;
                }
                pos += 4;
                uint32_t lo = 0;
                if (cp >= 0xD800 && cp <= 0xDBFF &&
                    pos + 2 < json.size() && json[pos + 1] == '\\' && json[pos + 2] == 'u' &&
                    detail::ReadHex4(json, pos + 3, lo) && lo >= 0xDC00 && lo <= 0xDFFF)
                {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    pos += 6;
                }
                if (cp >= 0xD800 && cp <= 0xDFFF)
                    cp = '?';
                AppendUtf8(out, cp);
                break;
            }
            default: out += json[pos]; break; // covers \" \\ and \/
            }
        }
        else
        {
            out += json[pos];
        }
        ++pos;
    }
    return out;
}

namespace detail {

inline bool IsJsonSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

// Position of the first character of `key`'s value, or npos. A name of a person
// or group may read like a key; only what a colon follows is one.
inline size_t FindJsonValue(const std::string& json, const std::string& key)
{
    const std::string needle = "\"" + key + "\"";
    const auto skipSpace = [&](size_t p) {
        while (p < json.size() && IsJsonSpace(json[p]))
            ++p;
        return p;
    };
    for (size_t at = json.find(needle); at != std::string::npos; at = json.find(needle, at + 1))
    {
        size_t pos = skipSpace(at + needle.size());
        if (pos >= json.size() || json[pos] != ':')
            continue;
        pos = skipSpace(pos + 1);
        return pos < json.size() ? pos : std::string::npos;
    }
    return std::string::npos;
}

} // namespace detail

// String value of `key`, or "" when it is absent or not a string.
inline std::string JsonStringField(const std::string& json, const std::string& key)
{
    size_t pos = detail::FindJsonValue(json, key);
    if (pos == std::string::npos || json[pos] != '"')
        return "";
    ++pos;
    return ReadJsonString(json, pos);
}

inline uint64_t JsonUint64Field(const std::string& json, const std::string& key)
{
    const size_t pos = detail::FindJsonValue(json, key);
    if (pos == std::string::npos || json[pos] < '0' || json[pos] > '9')
        return 0;
    return std::strtoull(json.c_str() + pos, nullptr, 10);
}

inline bool JsonBoolField(const std::string& json, const std::string& key, bool fallback)
{
    const size_t pos = detail::FindJsonValue(json, key);
    if (pos == std::string::npos)
        return fallback;
    if (json.compare(pos, 4, "true") == 0)
        return true;
    if (json.compare(pos, 5, "false") == 0)
        return false;
    return fallback;
}

// The raw text of each {...} element of the array `key`.
inline std::vector<std::string> JsonObjectArrayField(const std::string& json, const std::string& key)
{
    std::vector<std::string> out;
    size_t pos = detail::FindJsonValue(json, key);
    if (pos == std::string::npos || json[pos] != '[')
        return out;
    ++pos;
    while (pos < json.size())
    {
        while (pos < json.size() && (detail::IsJsonSpace(json[pos]) || json[pos] == ','))
            ++pos;
        if (pos >= json.size() || json[pos] != '{')
            break;

        const size_t start = pos;
        int depth = 0;
        while (pos < json.size())
        {
            const char c = json[pos];
            if (c == '"')
            {
                ++pos;
                while (pos < json.size() && json[pos] != '"')
                    pos += (json[pos] == '\\') ? 2 : 1;
            }
            else if (c == '{')
            {
                ++depth;
            }
            else if (c == '}' && --depth == 0)
            {
                ++pos;
                break;
            }
            ++pos;
        }
        if (depth != 0)
            break; // cut off in the middle of an element
        out.push_back(json.substr(start, pos - start));
    }
    return out;
}

inline std::vector<std::string> JsonStringArrayField(const std::string& json, const std::string& key)
{
    std::vector<std::string> out;
    size_t pos = detail::FindJsonValue(json, key);
    if (pos == std::string::npos || json[pos] != '[')
        return out;
    ++pos;
    while (pos < json.size())
    {
        while (pos < json.size() && (detail::IsJsonSpace(json[pos]) || json[pos] == ','))
            ++pos;
        if (pos >= json.size() || json[pos] != '"')
            break;
        ++pos;
        out.push_back(ReadJsonString(json, pos));
        if (pos < json.size())
            ++pos; // closing quote
    }
    return out;
}

// "trusted_roots" of GET /v1/status, or -1 when the node did not say.
inline int TrustedRootCount(uint32_t httpStatus, const std::string& body)
{
    const size_t pos = detail::FindJsonValue(body, "trusted_roots");
    if (httpStatus != 200 || pos == std::string::npos || body[pos] < '0' || body[pos] > '9')
        return -1;
    return static_cast<int>(JsonUint64Field(body, "trusted_roots"));
}

} // namespace dds
