// JoinStateKind.h
// The five-state directory-join classification, on its own so rules and tests
// can use it without windows.h. The probe is in DdsAuthBridge/JoinState.h.
//
// Numeric values must match the managed
// DDS.PolicyAgent.HostState.JoinState enum
// (DdsPolicyAgent/HostState/JoinState.cs). The contract is in
// docs/windows-ad-coexistence-spec.md 2.

#pragma once

#include <cstdint>

namespace dds {

enum class JoinState : uint32_t
{
    Workgroup       = 0,
    AdJoined        = 1,
    HybridJoined    = 2,
    EntraOnlyJoined = 3,
    Unknown         = 4,
};

} // namespace dds
