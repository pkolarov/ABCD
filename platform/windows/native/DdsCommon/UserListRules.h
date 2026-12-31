// UserListRules.h
// Which people get a logon tile, and which of their enrolments the tile
// stands for. Pure logic, used by the bridge and by the unit tests.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dds {

struct StagedUserEntry
{
    std::wstring subjectUrn;
    std::wstring displayName;
    std::wstring credentialId; // base64url
    bool         vaulted = false; // this PC holds a stored password for the key
    bool         vouched = false; // the node says it is approved
};

// Characters that no DDS ID has: control characters (a tab is one), line and
// paragraph separators, marks that turn the writing direction, and the double
// quote. The node refuses them in new IDs, but an ID from an older machine may
// carry them to fake a line in a list or to break out of a command line.
// Blanks are allowed: version 1.8.4 registered names with blanks.
// Test-DdsIdSafe in DdsConsole.Logic.ps1 has the same list.
inline bool HasUnsafeIdCharacter(const std::wstring& id)
{
    for (const wchar_t w : id)
    {
        const uint32_t c = static_cast<uint32_t>(w);
        if (c < 0x20 || (c >= 0x7F && c <= 0x9F) || c == L'"' || c == 0x061C ||
            c == 0x200E || c == 0x200F || (c >= 0x2028 && c <= 0x202E) ||
            (c >= 0x2066 && c <= 0x2069))
            return true;
    }
    return false;
}

// "S-1-5-21-..." and nothing else.
inline bool IsSidText(const std::wstring& s)
{
    if (s.size() < 7 || s.size() > 184 || s.compare(0, 4, L"S-1-") != 0)
        return false;
    bool lastDash = true;
    for (size_t i = 4; i < s.size(); ++i)
    {
        if (s[i] == L'-')
        {
            if (lastDash) return false;
            lastDash = true;
        }
        else if (s[i] >= L'0' && s[i] <= L'9')
        {
            lastDash = false;
        }
        else
        {
            return false;
        }
    }
    return !lastDash;
}

// Administrator identities approve people; they never sign in to a PC.
inline bool IsAdminUrn(const std::wstring& urn)
{
    static const std::wstring kPrefix = L"urn:vouchsafe:admin.";
    return urn.compare(0, kPrefix.size(), kPrefix) == 0;
}

// Two enrolments belong to one person when their URNs carry the same Windows
// SID as label (`urn:vouchsafe:<SID>.<hash>`, or a bare SID when the list comes
// from the vault). Any other label is free text that two people can share, so
// the whole URN is the key then.
inline std::wstring GroupKeyFromSubjectUrn(const std::wstring& urn)
{
    static const std::wstring kPrefix = L"urn:vouchsafe:";
    std::wstring label = urn;
    if (label.compare(0, kPrefix.size(), kPrefix) == 0)
        label = label.substr(kPrefix.size());
    const size_t dot = label.find(L'.');
    if (dot != std::wstring::npos)
        label = label.substr(0, dot);
    return IsSidText(label) ? label : urn;
}

inline int EnrollmentRank(const StagedUserEntry& e)
{
    if (e.vaulted) return 0;
    if (e.vouched) return 1;
    return 2;
}

// One tile per person. The tile stands for the enrolment most likely to work
// here: one with a stored password first, then an approved one, then the rest.
// Within a rank the node's order is kept. When the bridge signs the person in
// it offers every vaulted key of the same SID, so the others are not lost.
inline std::vector<StagedUserEntry> CollapseByUser(std::vector<StagedUserEntry> in)
{
    std::stable_sort(in.begin(), in.end(),
        [](const StagedUserEntry& a, const StagedUserEntry& b) {
            return EnrollmentRank(a) < EnrollmentRank(b);
        });

    std::vector<StagedUserEntry> out;
    std::vector<std::wstring>    seen;
    for (auto& e : in)
    {
        const std::wstring key = GroupKeyFromSubjectUrn(e.subjectUrn);
        if (std::find(seen.begin(), seen.end(), key) != seen.end())
            continue;
        seen.push_back(key);
        out.push_back(std::move(e));
    }
    return out;
}

// The list as it is sent: no administrators, one entry per person, at most
// `capacity`. `dropped` counts the people who did not fit.
inline std::vector<StagedUserEntry> PrepareUserList(
    std::vector<StagedUserEntry> in, size_t capacity, size_t& dropped)
{
    in.erase(std::remove_if(in.begin(), in.end(),
                 [](const StagedUserEntry& e) { return IsAdminUrn(e.subjectUrn); }),
             in.end());
    std::vector<StagedUserEntry> out = CollapseByUser(std::move(in));
    dropped = out.size() > capacity ? out.size() - capacity : 0;
    if (dropped)
        out.resize(capacity);
    return out;
}

// How many list entries fit into one message. The frame header counts too: the
// receiver checks header + payload against its buffer.
inline size_t UserListCapacity(size_t bufferSize, size_t frameHeader,
                               size_t listHeader, size_t entrySize, size_t maxUsers)
{
    if (bufferSize <= frameHeader + listHeader || entrySize == 0)
        return 0;
    return (std::min)((bufferSize - frameHeader - listHeader) / entrySize, maxUsers);
}

} // namespace dds
