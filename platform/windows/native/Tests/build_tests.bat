@echo off
REM build_tests.bat
REM Build DDS native test suite using Visual Studio 2022 Build Tools.
REM Produces in Tests\build (x64 Debug):
REM   dds_native_tests.exe  every test, including those that need Windows
REM   test_portable.exe     the part without Windows, also built on macOS and
REM                         Linux by build_portable_tests.sh
REM   test_logon_tile.exe   the logon tile, called the way LogonUI calls it
REM
REM Usage:
REM   cd platform\windows\native\Tests
REM   build_tests.bat
REM

setlocal enabledelayedexpansion

REM --- Locate VS 2022 build tools ---
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo ERROR: vswhere.exe not found. Install Visual Studio 2022 Build Tools.
    exit /b 1
)

REM `-products *` matches Build Tools as well as the Community/Pro/Enterprise IDEs.
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_INSTALL=%%i"
)

if not defined VS_INSTALL (
    echo ERROR: Visual Studio 2022 installation not found.
    exit /b 1
)

REM --- Initialize x64 environment ---
call "%VS_INSTALL%\VC\Auxiliary\Build\vcvarsall.bat" x64
if errorlevel 1 (
    echo ERROR: vcvarsall.bat failed.
    exit /b 1
)

REM --- Create output directory ---
set "OUT_DIR=%~dp0build"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

REM --- Compile ---
echo.
echo === Building DDS Native Tests (x64 Debug) ===
echo.

REM `/DDDS_TESTING` exposes the dds::SetJoinStateForTest seam in JoinState.cpp
REM (gated behind the same macro in production). Required by AD-11 tests in
REM test_ad_coexistence.cpp; production binaries never compile with this flag.
cl.exe /nologo ^
    /std:c++17 ^
    /EHsc ^
    /W3 ^
    /Zi ^
    /Od ^
    /MDd ^
    /D_DEBUG ^
    /DWIN32 ^
    /D_WINDOWS ^
    /DUNICODE ^
    /D_UNICODE ^
    /DDDS_TESTING ^
    /I"%~dp0..\DdsBridgeIPC" ^
    /I"%~dp0..\DdsAuthBridge" ^
    /I"%~dp0..\Helpers" ^
    /Fe:"%OUT_DIR%\dds_native_tests.exe" ^
    /Fd:"%OUT_DIR%\dds_native_tests.pdb" ^
    /Fo:"%OUT_DIR%\\" ^
    "%~dp0test_main.cpp" ^
    "%~dp0..\DdsBridgeIPC\ipc_protocol.cpp" ^
    "%~dp0..\DdsAuthBridge\JoinState.cpp" ^
    "%~dp0..\DdsAuthBridge\FileLog.cpp" ^
    "%~dp0..\DdsAuthBridge\CredentialVault.cpp" ^
    "%~dp0..\DdsAuthBridge\DdsNodeHttpClient.cpp" ^
    /link netapi32.lib shell32.lib advapi32.lib bcrypt.lib crypt32.lib winhttp.lib

if errorlevel 1 (
    echo.
    echo ERROR: Compilation failed.
    exit /b 1
)

REM --- The portable tests, without any Windows define ---
if not exist "%OUT_DIR%\portable" mkdir "%OUT_DIR%\portable"
cl.exe /nologo ^
    /std:c++17 ^
    /EHsc ^
    /W3 ^
    /Fe:"%OUT_DIR%\test_portable.exe" ^
    /Fo:"%OUT_DIR%\portable\\" ^
    "%~dp0test_portable.cpp"

if errorlevel 1 (
    echo.
    echo ERROR: Compilation of the portable tests failed.
    exit /b 1
)

REM --- The logon tile, built from the credential provider's own sources ---
if not exist "%OUT_DIR%\tile" mkdir "%OUT_DIR%\tile"
cl.exe /nologo ^
    /std:c++17 ^
    /EHsc ^
    /W3 ^
    /MDd ^
    /D_DEBUG ^
    /DWIN32 ^
    /D_WINDOWS ^
    /DUNICODE ^
    /D_UNICODE ^
    /I"%~dp0..\DdsBridgeIPC" ^
    /I"%~dp0..\Helpers" ^
    /I"%~dp0..\DdsCredentialProvider" ^
    /Fe:"%OUT_DIR%\test_logon_tile.exe" ^
    /Fo:"%OUT_DIR%\tile\\" ^
    "%~dp0test_logon_tile.cpp" ^
    "%~dp0..\DdsCredentialProvider\CDdsCredential.cpp" ^
    "%~dp0..\DdsCredentialProvider\DdsBridgeClient.cpp" ^
    "%~dp0..\DdsCredentialProvider\guid.cpp" ^
    "%~dp0..\DdsBridgeIPC\ipc_pipe_client.cpp" ^
    "%~dp0..\DdsBridgeIPC\ipc_protocol.cpp" ^
    "%~dp0..\Helpers\helpers.cpp" ^
    /link secur32.lib credui.lib netapi32.lib shlwapi.lib webauthn.lib bcrypt.lib ^
    user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib uuid.lib

if errorlevel 1 (
    echo.
    echo ERROR: Compilation of the logon tile tests failed.
    exit /b 1
)

echo.
echo === Build succeeded: %OUT_DIR%\dds_native_tests.exe ===
echo.

endlocal
exit /b 0
