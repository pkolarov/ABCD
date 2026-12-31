// SignInRules.h
// Decisions of the sign-in path (bridge and credential provider) that do not
// need Windows: which RP ID to use, what a failed account lookup means, when to
// reload the tile list, and how to wait for a reply on the pipe.

#pragma once

#include <cstdint>
#include <string>
#include "IpcErrorCodes.h"
#include "JoinStateKind.h"
#include "UserMessages.h"

namespace dds {

// ---------------------------------------------------------------------------
// Start of a sign-in (AD-08)
// ---------------------------------------------------------------------------

enum class StartAuthDecision
{
    Proceed,               // a stored password exists for this key
    ClaimMode,             // workgroup PC, first sign-in creates the account
    PreEnrollmentRequired, // domain PC without a stored password
    UnsupportedHost,       // Entra-only
    HostStateUnknown,      // refuse, but ask the person to retry
};

// Unknown must stay refused (spec 2.1: fail closed); it only gets its own code
// so nobody is told that a domain PC is Entra-joined.
inline StartAuthDecision DecideStartAuth(JoinState host, bool vaultMatched)
{
    if (host == JoinState::EntraOnlyJoined)
        return StartAuthDecision::UnsupportedHost;
    if (host == JoinState::Unknown)
        return StartAuthDecision::HostStateUnknown;
    if (vaultMatched)
        return StartAuthDecision::Proceed;
    return host == JoinState::Workgroup ? StartAuthDecision::ClaimMode
                                        : StartAuthDecision::PreEnrollmentRequired;
}

// IPC code + text for a host that cannot sign people in; SUCCESS otherwise.
inline FailureText HostRefusal(JoinState host)
{
    if (host == JoinState::EntraOnlyJoined)
        return { IPC_ERROR::UNSUPPORTED_HOST, UserMsg::UnsupportedHost };
    if (host == JoinState::Unknown)
        return { IPC_ERROR::HOST_STATE_UNKNOWN, UserMsg::HostStateUnknown };
    return { IPC_ERROR::SUCCESS, UserMsg::SignInFailed };
}

// A domain PC lists only people with a stored password here: it cannot create
// accounts, so any other tile would always fail. A workgroup PC lists everybody
// because a first sign-in creates the account (AD-09).
inline bool KeepOnThisHost(JoinState host, bool vaulted)
{
    return vaulted || (host != JoinState::AdJoined && host != JoinState::HybridJoined);
}

// The RP ID a key was registered under decides; for a first sign-in it is the
// configured one. The value the credential provider sends is a built-in
// default and never decides.
inline std::string EffectiveRpId(const std::string& vaultRpId, const std::string& configRpId)
{
    return vaultRpId.empty() ? configRpId : vaultRpId;
}

// ---------------------------------------------------------------------------
// Which sign-in a message or a worker thread belongs to
// ---------------------------------------------------------------------------

// Request ids are counted by each program that connects, so the id alone does
// not tell two connections apart.
struct SignInKey
{
    const void* client;
    uint32_t    clientId;
    uint32_t    seqId;
};

inline bool SameSignIn(const SignInKey& a, const SignInKey& b)
{
    return a.client != nullptr && a.client == b.client && a.clientId == b.clientId &&
           a.seqId == b.seqId;
}

// A worker can still wait for dds-node when the next sign-in has taken its
// place. It must stop then: what arrives from now on belongs to the other one.
inline bool SignInOver(uint64_t activeToken, uint64_t ownToken, bool cancelled)
{
    return cancelled || activeToken != ownToken;
}

// ---------------------------------------------------------------------------
// SID -> account name before the password is handed to Windows
// ---------------------------------------------------------------------------

enum class AccountLookup { Use, UseClaimedName, AccountGone, TryLater };

// `directoryAnswers` is false when the PC is in a domain and no domain
// controller can be reached.
inline AccountLookup AccountLookupOutcome(bool ok, uint32_t win32Error, bool haveClaimedName,
                                          bool directoryAnswers)
{
    if (ok)
        return AccountLookup::Use;
    if (haveClaimedName)
        return AccountLookup::UseClaimedName;
    // ERROR_NONE_MAPPED: Windows knows no account with this SID, or it could not
    // ask the domain controller. Everything else can work again later.
    return win32Error == 1332u && directoryAnswers ? AccountLookup::AccountGone
                                                   : AccountLookup::TryLater;
}

inline FailureText AccountLookupFailure(AccountLookup o)
{
    if (o == AccountLookup::AccountGone)
        return { IPC_ERROR::ACCOUNT_NOT_FOUND, UserMsg::AccountNotFound };
    return { IPC_ERROR::SERVICE_ERROR, UserMsg::AccountLookupFailed };
}

// ---------------------------------------------------------------------------
// Tile list reload
// ---------------------------------------------------------------------------

constexpr uint32_t kTileReloadMs = 5000;

// Reload when a key was just plugged in, and keep trying while one is plugged
// in but nobody is listed: the bridge often starts after the logon screen.
inline bool ShouldReload(bool connected, bool wasConnected, uint32_t count,
                         uint64_t msSinceLastTry)
{
    if (!connected)
        return false;
    if (!wasConnected)
        return true;
    return count == 0 && msSinceLastTry >= kTileReloadMs;
}

// An empty answer replaces the listed people only when the bridge really said
// so. A bridge that is restarting or cannot reach dds-node must not make the
// tiles disappear.
inline bool KeepListedPeople(uint32_t listed, uint32_t answered, bool bridgeUp,
                             uint32_t statusCode)
{
    return listed > 0 && answered == 0 &&
           (!bridgeUp || statusCode == IPC_ERROR::SERVICE_ERROR);
}

// ---------------------------------------------------------------------------
// Waiting for a reply on the pipe
// ---------------------------------------------------------------------------

enum class PipeRead { Message, Timeout, Disconnected };

// Time the bridge gets to check a touch with dds-node. Without it a key touched
// in the last second of the wait was reported as "not touched in time".
constexpr uint64_t kCheckAfterTouchMs = 20000;

inline uint64_t DeadlineAfterTouch(uint64_t deadlineMs, uint64_t nowMs)
{
    const uint64_t atLeast = nowMs + kCheckAfterTouchMs;
    return deadlineMs > atLeast ? deadlineMs : atLeast;
}

// Win32 errors after which the pipe handle is useless and must be closed so
// the next request reconnects. ERROR_MORE_DATA is here because the rest of a
// too-long message would otherwise be read as the start of the next one.
inline bool PipeNeedsReconnect(uint32_t win32Error)
{
    switch (win32Error)
    {
    case 6u:   // ERROR_INVALID_HANDLE
    case 109u: // ERROR_BROKEN_PIPE
    case 232u: // ERROR_NO_DATA (the other end is closing)
    case 233u: // ERROR_PIPE_NOT_CONNECTED
    case 234u: // ERROR_MORE_DATA
        return true;
    default:
        return false;
    }
}

// Reads until a message for `wantSeq` arrives. Replies to earlier requests that
// came too late are dropped, so they cannot be taken for the answer to this
// one. A closed pipe ends the wait at once instead of using up the time limit.
//
//   read(sliceMs, seq) -> PipeRead   reads one message and reports its seq id
//   now()              -> ms         monotonic clock
//
// `acceptBroadcast` also accepts seq id 0 (not tied to a request).
template <class ReadFn, class NowFn>
PipeRead ReadReplyFor(uint32_t wantSeq, bool acceptBroadcast, uint64_t deadlineMs,
                      uint32_t sliceMs, ReadFn read, NowFn now)
{
    for (;;)
    {
        const uint64_t t = now();
        if (t >= deadlineMs)
            return PipeRead::Timeout;
        const uint64_t left = deadlineMs - t;
        uint32_t seq = 0;
        const PipeRead r = read(left < sliceMs ? static_cast<uint32_t>(left) : sliceMs, seq);
        if (r == PipeRead::Disconnected)
            return r;
        if (r == PipeRead::Timeout)
            continue;
        if (seq == wantSeq || (acceptBroadcast && seq == 0))
            return PipeRead::Message;
    }
}

// Sends a request and, when the pipe turns out to be dead (the bridge was
// restarted), reconnects and sends it once more.
//
//   connect() -> bool        send() -> bool        connected() -> bool
template <class ConnectFn, class SendFn, class ConnectedFn>
bool SendWithReconnect(ConnectFn connect, SendFn send, ConnectedFn connected)
{
    if (!connect())
        return false;
    if (send())
        return true;
    if (connected())
        return false; // the pipe is alive; the request itself was refused
    return connect() && send();
}

} // namespace dds
