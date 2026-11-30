/* The DoctorAI Control Panel entry launches the native local status window. */
#include <windows.h>
#include <cpl.h>
#include <shellapi.h>

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(instance);
    return TRUE;
}

LONG CALLBACK CPlApplet(HWND owner, UINT message, LPARAM first, LPARAM second)
{
    WCHAR path[MAX_PATH];
    UINT length;
    CPLINFO *info;
    (void)first;
    switch (message) {
    case CPL_INIT: return TRUE;
    case CPL_GETCOUNT: return 1;
    case CPL_INQUIRE:
        info = (CPLINFO *)second;
        info->idIcon = 1;
        info->idName = 2;
        info->idInfo = 3;
        info->lData = 0;
        return 0;
    case CPL_DBLCLK:
        length = GetSystemDirectoryW(path, ARRAYSIZE(path));
        if (length && length < MAX_PATH - 16) {
            lstrcatW(path, L"\\DoctorAI.exe");
            if ((INT_PTR)ShellExecuteW(owner, L"open", path, NULL, NULL, SW_SHOWNORMAL) > 32) return 0;
        }
        MessageBoxW(owner, L"The DoctorAI monitor is unavailable.", L"DoctorAI", MB_OK | MB_ICONWARNING);
        return 0;
    case CPL_STOP: case CPL_EXIT: return 0;
    }
    return 1;
}
