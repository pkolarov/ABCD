// test_logon_tile.cpp
// Calls the logon tile the way LogonUI does, with [out] parameters that hold
// rubbish on entry. No Auth Bridge runs here, so every sign-in is refused; the
// tile must say why and must not touch the rubbish.
//
// A program of its own: the tile's sources need the Windows SDK's WebAuthn
// library and stand-ins for what the DLL provides.

#include "test_framework.h"

#include "../DdsCredentialProvider/CDdsCredential.h"
#include "../DdsCommon/UserMessages.h"

// Provided by Dll.cpp and CDdsProvider.cpp in the real DLL.
HINSTANCE g_hinst = NULL;
void DllAddRef() {}
void DllRelease() {}
void CPLog(const char*, ...) {}

namespace {

// CoTaskMemFree() of this address ends the program.
PWSTR const kRubbish = reinterpret_cast<PWSTR>(static_cast<ULONG_PTR>(0x11));

// Gives back the text and frees it. `shown` is false when the tile set no text.
std::wstring TakeText(PWSTR text, bool& shown)
{
    shown = text != nullptr && text != kRubbish;
    std::wstring copy = shown ? text : L"";
    if (shown)
        CoTaskMemFree(text);
    return copy;
}

CDdsCredential* MakeTile(PCWSTR subjectUrn)
{
    CDdsCredential* tile = new CDdsCredential();
    tile->Initialize(CPUS_LOGON, s_rgCredProvFieldDescriptors, s_rgFieldStatePairs,
                     L"Test Person", L"Security key", subjectUrn, L"AAAA",
                     subjectUrn[0] == L'\0');
    return tile;
}

} // namespace

DDS_TEST(Tile_FailedSignInSaysWhy)
{
    CDdsCredential* tile = MakeTile(L"urn:vouchsafe:test.person");
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response = CPGSR_RETURN_CREDENTIAL_FINISHED;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION   packed   = {};
    PWSTR                           text = kRubbish;
    CREDENTIAL_PROVIDER_STATUS_ICON icon = static_cast<CREDENTIAL_PROVIDER_STATUS_ICON>(77);

    const HRESULT hr = tile->GetSerialization(&response, &packed, &text, &icon);

    bool shown = false;
    const std::wstring said = TakeText(text, shown);
    DDS_ASSERT(hr == S_OK, "a failure code would make LogonUI drop the text");
    DDS_ASSERT(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED, "the tile stays selected");
    DDS_ASSERT(packed.rgbSerialization == nullptr, "no credential is handed over");
    DDS_ASSERT(shown && said == dds::UserText(dds::UserMsg::BridgeNotRunning),
               "the text names the service that does not run");
    DDS_ASSERT(icon == CPSI_ERROR, "with the error icon");
    tile->Release();
}

DDS_TEST(Tile_PlaceholderSaysWhatIsMissing)
{
    CDdsCredential* tile = MakeTile(L"");
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response = CPGSR_RETURN_CREDENTIAL_FINISHED;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION   packed   = {};
    PWSTR                           text = kRubbish;
    CREDENTIAL_PROVIDER_STATUS_ICON icon = static_cast<CREDENTIAL_PROVIDER_STATUS_ICON>(77);

    const HRESULT hr = tile->GetSerialization(&response, &packed, &text, &icon);

    bool shown = false;
    const std::wstring said = TakeText(text, shown);
    DDS_ASSERT(hr == S_OK && response == CPGSR_NO_CREDENTIAL_NOT_FINISHED,
               "nobody is signed in");
    DDS_ASSERT(shown && !said.empty(), "the tile says what is missing");
    DDS_ASSERT(icon == CPSI_WARNING, "with the warning icon");
    tile->Release();
}

DDS_TEST(Tile_ReportResultWithoutOwnText)
{
    CDdsCredential* tile = MakeTile(L"urn:vouchsafe:test.person");
    PWSTR                           text = kRubbish;
    CREDENTIAL_PROVIDER_STATUS_ICON icon = static_cast<CREDENTIAL_PROVIDER_STATUS_ICON>(77);

    // STATUS_SUCCESS: Windows shows nothing and neither does the tile.
    DDS_ASSERT(tile->ReportResult(0, 0, &text, &icon) == S_OK, "never fails");
    DDS_ASSERT(text == nullptr && icon == CPSI_NONE, "no text of its own");
    tile->Release();
}

int main()
{
    return RunAllDdsTests();
}
