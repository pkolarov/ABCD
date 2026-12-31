// KeyRules.h
// Which of several plugged-in security keys to use when the bridge talks to
// them itself (sign-in right after a restart). The device access is passed in,
// so this is tested with made-up keys.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dds {

// Answer of a key to the silent question "do you hold one of these
// credentials?" (getAssertion with up=false: no touch, no light).
enum class KeyProbe
{
    Match,
    NoMatch,
    Unknown, // not asked, no answer, or the key refuses silent questions
};

inline KeyProbe ProbeFromCtapStatus(uint8_t status)
{
    if (status == 0x00) return KeyProbe::Match;
    if (status == 0x2E) return KeyProbe::NoMatch; // CTAP2_ERR_NO_CREDENTIALS
    return KeyProbe::Unknown;
}

// Keys that hold a credential come first, then those that gave no clear answer.
// Keys that said no are left out, so nobody is asked to touch the wrong one.
inline std::vector<size_t> KeysToTry(const std::vector<KeyProbe>& probes)
{
    std::vector<size_t> order;
    for (KeyProbe wanted : { KeyProbe::Match, KeyProbe::Unknown })
        for (size_t i = 0; i < probes.size(); ++i)
            if (probes[i] == wanted)
                order.push_back(i);
    return order;
}

// Tries the keys in order. A success, a cancel and "no touch in time" end the
// search; any other failure moves on to the next key. The first real failure is
// reported, because it says more than "not registered".
//
//   tryKey(index) -> Result    Result has success, cancelled, timedOut and
//                              noCredentialPresent
template <class Result, class TryFn>
Result TryKeysInOrder(const std::vector<size_t>& order, TryFn tryKey)
{
    Result firstFailure;
    firstFailure.noCredentialPresent = true;
    bool haveFailure = false;
    for (size_t i : order)
    {
        Result r = tryKey(i);
        if (r.success || r.cancelled || r.timedOut)
            return r;
        if (!r.noCredentialPresent && !haveFailure)
        {
            firstFailure = r;
            haveFailure  = true;
        }
    }
    return firstFailure;
}

} // namespace dds
