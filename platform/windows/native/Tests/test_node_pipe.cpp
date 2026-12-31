// test_node_pipe.cpp
// The client of the dds-node pipe against a server that is not dds-node.
//
// Included by test_main.cpp -- do NOT compile separately.

#include <string>
#include <thread>
#include "../DdsAuthBridge/DdsNodeHttpClient.h"

// Serves one request on a pipe of its own and notes how far it may go in the
// name of the caller.
struct ImpostorNode
{
    std::string  address = "pipe:dds-test-" + std::to_string(GetCurrentProcessId());
    std::wstring path    = L"\\\\.\\pipe\\dds-test-" + std::to_wstring(GetCurrentProcessId());
    HANDLE       pipe    = INVALID_HANDLE_VALUE;
    bool         asked   = false;
    DWORD        level   = 0xFFFFFFFF; // SECURITY_IMPERSONATION_LEVEL
    std::thread  thread;

    explicit ImpostorNode(const std::string& reply)
    {
        pipe = CreateNamedPipeW(path.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT,
                                1, 8192, 8192, 0, NULL);
        if (pipe != INVALID_HANDLE_VALUE)
            thread = std::thread([this, reply] { Serve(reply); });
    }

    void Serve(const std::string& reply)
    {
        if (ConnectNamedPipe(pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED)
        {
            char  request[4096];
            DWORD n = 0;
            asked = ReadFile(pipe, request, sizeof(request), &n, NULL) && n > 0;
            if (asked && ImpersonateNamedPipeClient(pipe))
            {
                HANDLE token = NULL;
                if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
                {
                    GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof(level), &n);
                    CloseHandle(token);
                }
                RevertToSelf();
            }
            WriteFile(pipe, reply.data(), static_cast<DWORD>(reply.size()), &n, NULL);
            FlushFileBuffers(pipe);
        }
        CloseHandle(pipe);
    }

    ~ImpostorNode() { Finish(); }

    void Finish()
    {
        if (!thread.joinable())
            return;
        // Ends the wait for a client that never came.
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
        thread.join();
    }
};

DDS_TEST(node_pipe_impostor_cannot_act_as_the_caller)
{
    ImpostorNode node("HTTP/1.1 200 OK\r\n\r\n{\"node_urn\":\"urn:vouchsafe:fake\"}");
    CDdsNodeHttpClient client;
    client.SetBaseUrl(node.address);
    const DdsNodeInfoResult answer = client.GetNodeInfo();
    node.Finish();

    DDS_ASSERT(node.asked, "setup: the request arrived");
    DDS_ASSERT(node.level == SecurityIdentification,
               "the server may see who calls, but not use the caller's rights");
    DDS_ASSERT(!answer.success, "an answer without the signature of this PC's node is refused");
}
