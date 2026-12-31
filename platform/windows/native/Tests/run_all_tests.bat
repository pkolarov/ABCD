@echo off
REM run_all_tests.bat
REM Run the DDS native test suite.
REM
REM Usage:
REM   cd platform\windows\native\Tests
REM   run_all_tests.bat
REM

setlocal
set "RESULT=0"

for %%t in (dds_native_tests test_portable test_logon_tile) do (
    echo.
    echo === Running %%t ===
    echo.
    if not exist "%~dp0build\%%t.exe" (
        echo ERROR: Tests\build\%%t.exe not found. Run build_tests.bat first.
        set "RESULT=1"
    ) else (
        "%~dp0build\%%t.exe" || set "RESULT=1"
    )
)

if %RESULT% equ 0 (
    echo All tests passed.
) else (
    echo Some tests FAILED.
)

endlocal & exit /b %RESULT%
