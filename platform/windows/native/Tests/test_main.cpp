// test_main.cpp
// Native test program for Windows: every test, including the ones that need
// the Windows API. The portable subset also builds alone, see
// test_portable.cpp.
//

#include "test_framework.h"

// ============================================================================
// Include individual test files -- they use DDS_TEST / DDS_ASSERT above
// ============================================================================

#include "test_ipc_messages.cpp"
#include "test_dds_auth.cpp"
#include "test_dds_bridge_selection.cpp"
#include "test_join_state.cpp"
#include "test_api_addr_resolve.cpp"
// AD-11 — must follow test_join_state.cpp because it pins the JoinState
// cache via dds::SetJoinStateForTest. The probe-based tests in
// test_join_state.cpp run first and use DetectJoinState() (which bypasses
// the cache), so the ordering is safe.
#include "test_ad_coexistence.cpp"
#include "test_user_messages.cpp"
#include "test_signin_rules.cpp"
#include "test_tray_rules.cpp"
#include "test_enroll_args.cpp"
#include "test_malformed_input.cpp"
#include "test_vault.cpp"
#include "test_node_pipe.cpp"
#include "test_user_account.cpp"

int main()
{
    return RunAllDdsTests();
}
