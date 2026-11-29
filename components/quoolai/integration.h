#ifndef XP25_QUOOLAI_INTEGRATION_H
#define XP25_QUOOLAI_INTEGRATION_H

#include <windows.h>

#define QUA_CLASS L"XP25.QuoolAI.Broker.1"
#define QUA_SELECT_MESSAGE L"XP25.QuoolAI.Select.1"
#define QUA_EXPLAIN_MESSAGE L"XP25.QuoolAI.Explain.1"

/* Optional integration for an application's own WM_HELP and WM_SYSCOMMAND
 * handlers. Call with the actual active top level and a window-only HELPINFO
 * item. A declined or absent broker leaves the caller's Help path available.
 * The request contains handles only. Never send text or a pointer. */
static BOOL QuoolAI_RequestHelp(HWND root, HWND item)
{
    HWND broker = FindWindowExW(HWND_MESSAGE, NULL, QUA_CLASS, NULL);
    DWORD_PTR accepted = 0;
    UINT message;
    if (!broker || !root || GetForegroundWindow() != root) return FALSE;
    message = RegisterWindowMessageW(item ? QUA_EXPLAIN_MESSAGE : QUA_SELECT_MESSAGE);
    return message && SendMessageTimeoutW(broker, message, (WPARAM)root, (LPARAM)item,
                SMTO_ABORTIFHUNG | SMTO_BLOCK, 120, &accepted) && accepted == 1;
}

#endif
