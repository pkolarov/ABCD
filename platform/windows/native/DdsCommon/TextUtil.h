// TextUtil.h
// UTF-8 <-> wide conversion without any Windows dependency, so the unit tests
// run on every platform.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dds {

// Appends one code point; wchar_t is UTF-16 on Windows and UTF-32 elsewhere.
inline void AppendCodePoint(std::wstring& out, uint32_t cp)
{
    if (sizeof(wchar_t) == 2 && cp > 0xFFFF)
    {
        cp -= 0x10000;
        out.push_back(static_cast<wchar_t>(0xD800 + (cp >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00 + (cp & 0x3FF)));
        return;
    }
    out.push_back(static_cast<wchar_t>(cp));
}

inline void AppendUtf8(std::string& out, uint32_t cp)
{
    if (cp < 0x80)
    {
        out.push_back(static_cast<char>(cp));
    }
    else if (cp < 0x800)
    {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else if (cp < 0x10000)
    {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    else
    {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

// Malformed input never fails; bad bytes become '?', so a damaged message is
// still readable.
inline std::wstring WidenUtf8(const std::string& in)
{
    // The first character that needs this many further bytes. A smaller one was
    // written longer than allowed, which could hide it from a check of the bytes.
    static const uint32_t kFirst[] = { 0, 0x80, 0x800, 0x10000 };
    std::wstring out;
    out.reserve(in.size());
    size_t i = 0;
    while (i < in.size())
    {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        uint32_t cp   = 0;
        size_t   more = 0;
        if (c < 0x80)                { cp = c;        more = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; more = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; more = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; more = 3; }
        else { out.push_back(L'?'); ++i; continue; }

        bool ok = (i + more < in.size());
        for (size_t k = 1; ok && k <= more; ++k)
        {
            const unsigned char n = static_cast<unsigned char>(in[i + k]);
            if ((n & 0xC0) != 0x80) ok = false;
            else cp = (cp << 6) | (n & 0x3F);
        }
        if (!ok || cp < kFirst[more] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        {
            out.push_back(L'?');
            ++i;
            continue;
        }
        AppendCodePoint(out, cp);
        i += more + 1;
    }
    return out;
}

inline std::string NarrowUtf8(const std::wstring& in)
{
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i)
    {
        uint32_t cp = static_cast<uint32_t>(in[i]);
        if (sizeof(wchar_t) == 2)
        {
            cp &= 0xFFFF;
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < in.size())
            {
                const uint32_t lo = static_cast<uint32_t>(in[i + 1]) & 0xFFFF;
                if (lo >= 0xDC00 && lo <= 0xDFFF)
                {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    ++i;
                }
            }
        }
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            cp = '?';
        AppendUtf8(out, cp);
    }
    return out;
}

} // namespace dds
