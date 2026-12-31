// PasswordPrompt.h
// Asks for a Windows password and checks it with Windows before it is stored.

#pragma once

#include <windows.h>
#include <string>
#include "UserAccount.h"

// True when `outPassword` holds the account's password, or when Windows could
// not check it and the person chose to go on. False when the person cancelled
// or typed a wrong password too often; they have already been told.
bool PromptForWindowsPassword(HWND owner, const wchar_t* title,
                              const UserAccount& account, std::wstring& outPassword);
