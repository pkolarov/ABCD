// NodeAddress.h
// Reads the ApiAddr setting: "http://host:port", "pipe:<name>" or
// "pipe:\\.\pipe\<name>".

#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>

namespace dds {

constexpr uint16_t kDefaultNodePort = 5551;

struct NodeAddress
{
    bool        isPipe = false;
    std::string pipeName;                 // bare name, without the \\.\pipe\ prefix
    std::string host;                     // TCP only
    uint16_t    port = kDefaultNodePort;  // TCP only
};

inline NodeAddress ParseNodeAddress(const std::string& baseUrl)
{
    NodeAddress a;
    if (baseUrl.compare(0, 5, "pipe:") == 0)
    {
        // The Rust config accepts a bare name or a full pipe path; both mean
        // the same pipe.
        static const std::string kPrefix = "\\\\.\\pipe\\";
        a.isPipe   = true;
        a.pipeName = baseUrl.substr(5);
        if (a.pipeName.compare(0, kPrefix.size(), kPrefix) == 0)
            a.pipeName = a.pipeName.substr(kPrefix.size());
        return a;
    }

    std::string url = baseUrl;
    const size_t schemeEnd = url.find("://");
    if (schemeEnd != std::string::npos)
        url = url.substr(schemeEnd + 3);
    while (!url.empty() && url.back() == '/')
        url.pop_back();

    const size_t colon = url.find(':');
    a.host = url.substr(0, colon);
    if (colon != std::string::npos)
        a.port = static_cast<uint16_t>(std::atoi(url.c_str() + colon + 1));
    return a;
}

} // namespace dds
