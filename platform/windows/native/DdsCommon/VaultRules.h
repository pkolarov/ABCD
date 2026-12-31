// VaultRules.h
// What may happen to the list of stored passwords. Works on any entry type with
// userSid and credentialId, so it is tested without Windows.

#pragma once

#include <algorithm>
#include <cstdint>
#include <vector>

namespace dds {

// Only a missing file (or folder) means that nobody is enrolled yet. Any other
// error, for example a file that a virus scanner has open, must be reported:
// the next save would replace every stored password with an empty list.
inline bool VaultFileMissing(uint32_t openError)
{
    return openError == 2u || openError == 3u; // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
}

template <class Entry, class Pred>
size_t EraseEntriesIf(std::vector<Entry>& entries, Pred pred)
{
    const size_t before = entries.size();
    entries.erase(std::remove_if(entries.begin(), entries.end(), pred), entries.end());
    return before - entries.size();
}

// Adds the entry; an older one for the same person and key is replaced.
template <class Entry>
void PutEntry(std::vector<Entry>& entries, const Entry& entry)
{
    EraseEntriesIf(entries, [&](const Entry& e) {
        return e.userSid == entry.userSid && e.credentialId == entry.credentialId;
    });
    entries.push_back(entry);
}

// Adds the entry and removes all others of the same person. For a first sign-in
// that gave the account a new password: the others hold the old one.
template <class Entry>
void PutOnlyEntry(std::vector<Entry>& entries, const Entry& entry)
{
    EraseEntriesIf(entries, [&](const Entry& e) { return e.userSid == entry.userSid; });
    entries.push_back(entry);
}

} // namespace dds
