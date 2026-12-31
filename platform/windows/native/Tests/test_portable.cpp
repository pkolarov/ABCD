// test_portable.cpp
// The part of the native tests that needs no Windows: every rule and every
// sentence in DdsCommon/. Builds on macOS, Linux and Windows:
//
//   ./build_portable_tests.sh          (clang++ or g++, builds and runs)
//   build_tests.bat                    (cl.exe; the same tests are also part
//                                       of dds_native_tests.exe)

#include "test_framework.h"

#include "test_dds_auth.cpp"
#include "test_dds_bridge_selection.cpp"
#include "test_api_addr_resolve.cpp"
#include "test_user_messages.cpp"
#include "test_signin_rules.cpp"
#include "test_tray_rules.cpp"
#include "test_enroll_args.cpp"
#include "test_malformed_input.cpp"

int main()
{
    return RunAllDdsTests();
}
