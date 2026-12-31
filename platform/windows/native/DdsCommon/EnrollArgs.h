// EnrollArgs.h
// The command line of dds-enroll-user.exe, and the name an administrator gets.
// No windows.h, so Tests/ checks both on any OS.

#pragma once

#include <algorithm>
#include <cstddef>
#include <string>
#include <vector>
#include "UserListRules.h"

namespace dds {

enum class EnrollMode { None, Help, PasswordStdin, NewUser, Vouch, RevokeVouch, AdminSetup, AdminRequest, AdminRenew };

// Letters, digits and the characters in `more`: a purpose or a key id.
inline bool IsPlainWord(const std::wstring& s, const wchar_t* more)
{
    return s.find_first_not_of(std::wstring(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                            L"0123456789") + more) == std::wstring::npos;
}

struct EnrollArgs
{
    EnrollMode   mode = EnrollMode::None;
    std::wstring label;        // --label <username>
    std::wstring displayName;  // --display-name "<Full Name>"
    std::wstring subjectUrn;   // --subject-urn <urn>
    std::wstring purpose;      // --purpose <dds:...>
    std::wstring credentialId; // --credential-id <b64url> (else registry)
    std::wstring error;        // why nothing may be done, or empty
};

// `args` is the command line without the program name.
//
// **Security**: an ID comes from another machine. If one ever breaks out of
// its quotes, the rest of it arrives here as further options, and "--purpose
// dds:admin" would make the administrator sign away the domain. So an option
// that is repeated, not known, or not meant for this step stops the program
// before any touch. The last one matters most: "--label" could otherwise
// swallow the real purpose without repeating anything.
inline EnrollArgs ParseEnrollArgs(const std::vector<std::wstring>& args)
{
    struct Mode  { const wchar_t* name; EnrollMode mode; };
    struct Value { const wchar_t* name; std::wstring EnrollArgs::* field; };
    static const Mode kModes[] = {
        { L"--password-stdin", EnrollMode::PasswordStdin },
        { L"--new-user",       EnrollMode::NewUser },
        { L"--vouch",          EnrollMode::Vouch },
        { L"--revoke-vouch",   EnrollMode::RevokeVouch },
        { L"--admin-setup",    EnrollMode::AdminSetup },
        { L"--admin-request",  EnrollMode::AdminRequest },
        { L"--admin-renew",    EnrollMode::AdminRenew },
    };
    static const Value kValues[] = {
        { L"--label",         &EnrollArgs::label },
        { L"--display-name",  &EnrollArgs::displayName },
        { L"--subject-urn",   &EnrollArgs::subjectUrn },
        { L"--purpose",       &EnrollArgs::purpose },
        { L"--credential-id", &EnrollArgs::credentialId },
    };

    EnrollArgs out;
    const auto refuse = [&out](const std::wstring& why) {
        out.error = why + L" Nothing was done.";
        return out;
    };

    for (const auto& a : args)
        if (a == L"--help" || a == L"-h" || a == L"/?")
        {
            out.mode = EnrollMode::Help;
            return out;
        }

    std::vector<std::wstring> seen;
    for (size_t i = 0; i < args.size(); ++i)
    {
        const std::wstring& a = args[i];
        const Mode*  mode  = nullptr;
        const Value* value = nullptr;
        for (const auto& m : kModes)
            if (a == m.name) mode = &m;
        for (const auto& v : kValues)
            if (a == v.name) value = &v;
        if (!mode && !value)
            return refuse(L"This program was started with something it does not know"
                          + (a.size() <= 40 && !HasUnsafeIdCharacter(a) ? L": " + a + L"." : std::wstring(L".")));
        if (std::find(seen.begin(), seen.end(), a) != seen.end())
            return refuse(L"This program was started with " + a + L" more than once.");
        seen.push_back(a);
        if (mode)
        {
            if (out.mode != EnrollMode::None)
                return refuse(L"This program was told to do two things at once.");
            out.mode = mode->mode;
            continue;
        }
        if (i + 1 >= args.size())
            return refuse(L"The value of " + a + L" is missing.");
        out.*(value->field) = args[++i];
    }

    if (out.mode == EnrollMode::None)
        return refuse(L"Say what to do: exactly one of --password-stdin, --new-user, --vouch, "
                      L"--revoke-vouch, --admin-setup, --admin-request or --admin-renew.");
    const bool grant = out.mode == EnrollMode::Vouch || out.mode == EnrollMode::RevokeVouch;
    for (const auto& name : seen)
    {
        const bool forNewUser = name == L"--label" || name == L"--display-name";
        const bool forGrant   = name == L"--subject-urn" || name == L"--purpose" || name == L"--credential-id";
        if ((forNewUser && out.mode != EnrollMode::NewUser &&
             !(name == L"--label" && (out.mode == EnrollMode::AdminSetup ||
                                       out.mode == EnrollMode::AdminRequest))) ||
            (forGrant && !grant &&
             !(name == L"--credential-id" && out.mode == EnrollMode::AdminRenew)))
            return refuse(L"This program was started with " + name + L", which does not belong to this step.");
    }
    if (HasUnsafeIdCharacter(out.subjectUrn))
        return refuse(L"The ID contains characters that no DDS ID has.");
    if (!IsPlainWord(out.purpose, L":._-"))
        return refuse(L"The value of --purpose is not a permission of DDS.");
    if (!IsPlainWord(out.credentialId, L"-_="))
        return refuse(L"The value of --credential-id is not a key id.");
    switch (out.mode)
    {
    case EnrollMode::NewUser:
        if (out.label.empty() || out.displayName.empty())
            return refuse(L"--new-user needs --label and --display-name.");
        break;
    case EnrollMode::Vouch:
        if (out.subjectUrn.empty() || out.purpose.empty())
            return refuse(L"--vouch needs --subject-urn and --purpose.");
        break;
    case EnrollMode::RevokeVouch:
        // Without --purpose every approval this administrator gave is revoked.
        // An empty one is a mistake of the caller and must not mean the same.
        if (out.subjectUrn.empty())
            return refuse(L"--revoke-vouch needs --subject-urn.");
        if (out.purpose.empty() && std::find(seen.begin(), seen.end(), L"--purpose") != seen.end())
            return refuse(L"The value of --purpose is missing.");
        break;
    case EnrollMode::None:
    case EnrollMode::Help:
    case EnrollMode::PasswordStdin:
    case EnrollMode::AdminSetup:
    case EnrollMode::AdminRenew:
        break;
    }
    return out;
}

// The name an administrator is registered with, so that two of them can be
// told apart. dds-fido2 builds the same one.
inline std::wstring AdminDisplayName(const std::wstring& label)
{
    static const wchar_t* const kTitle = L"DDS Administrator";
    std::wstring name;
    for (const wchar_t c : label)
        if (!HasUnsafeIdCharacter(std::wstring(1, c)))
            name.push_back(c);
    const size_t first = name.find_first_not_of(L' ');
    name = first == std::wstring::npos ? std::wstring() : name.substr(first, 64);
    name.erase(name.find_last_not_of(L' ') + 1);
    if (name.empty() || name == L"admin")
        return kTitle;
    return name + L" (" + kTitle + L")";
}

} // namespace dds
