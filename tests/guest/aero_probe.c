/* XP25 Aero: visual-style operations in the guest, each reported as one line on COM1
   (and appended to C:\xp25\aero-probe.log).

     aero_probe check <path>                  CheckThemeSignature (uxtheme #29): XP25_AERO_CHECK=<hr> <path>
     aero_probe enum                          EnumThemes over %SystemRoot%\Resources\Themes (#8):
                                              XP25_AERO_ENUM <file>|<display name>, then XP25_AERO_ENUM_COUNT=<n>
     aero_probe apply <path> <color> <size>   SetSystemVisualStyle (SP3 #65, four arguments, ret 0x10)
     aero_probe classic                       ApplyTheme(NULL, 0, NULL) (#4): Windows Classic
     aero_probe perf <n>                      n frame repaints and n frame-changing resizes: XP25_AERO_PERF=frame_us:<avg> resize_us:<avg>
     aero_probe mem                           XP25_AERO_MEM=commit_kb:<used> avail_phys_kb:<n>
     aero_probe identity                      XP25_AERO_IDENTITY=admin|<user> or standard|<user> (token membership)
     aero_probe display                       current display mode and the visible Pinball window rectangle/style
     aero_probe watch-display                 detached, bounded mode/window observer (no foreground console during full screen)
     aero_probe stop-display                  stop that session's observer
     aero_probe current                       the user's theme (ThemeManager): XP25_AERO_CURRENT=<active|inactive>|<file>|<color>|<size>

   uxtheme.dll is loaded at run time; private functions are taken by ordinal (their prototypes are in
   public/internal/shell/inc/uxthemep.h). Exit code: the HRESULT of the operation (0 on success). */
#define WINVER 0x0501
#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef HRESULT (WINAPI *CHECK_FN)(LPCWSTR);
typedef BOOL (CALLBACK *ENUM_CB)(int, LPCWSTR, LPCWSTR, LPCWSTR, int, LPARAM);
typedef HRESULT (WINAPI *ENUM_FN)(LPCWSTR, ENUM_CB, LPARAM);
typedef HRESULT (WINAPI *SETSTYLE_FN)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *APPLY_FN)(HANDLE, DWORD, HWND);

static void emit(const char *text)
{
    DWORD n, t0 = GetTickCount();
    HANDLE h, f;
    do {
        h = CreateFileA("COM1", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        Sleep(50);
    } while (GetTickCount() - t0 < 5000);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, text, lstrlenA(text), &n, NULL);
        WriteFile(h, "\r\n", 2, &n, NULL);
        CloseHandle(h);
    }
    f = CreateFileA("C:\\xp25\\aero-probe.log", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        WriteFile(f, text, lstrlenA(text), &n, NULL);
        WriteFile(f, "\r\n", 2, &n, NULL);
        CloseHandle(f);
    }
}

static void emitw(const char *prefix, LPCWSTR a, LPCWSTR b, LPCWSTR c)
{
    char line[1400];
    char wa[400], wb[400], wc[400];
    wa[0] = wb[0] = wc[0] = 0;
    if (a) WideCharToMultiByte(CP_ACP, 0, a, -1, wa, sizeof(wa), NULL, NULL);
    if (b) WideCharToMultiByte(CP_ACP, 0, b, -1, wb, sizeof(wb), NULL, NULL);
    if (c) WideCharToMultiByte(CP_ACP, 0, c, -1, wc, sizeof(wc), NULL, NULL);
    wsprintfA(line, "%s%s%s%s%s%s", prefix, wa, b ? "|" : "", wb, c ? "|" : "", wc);
    emit(line);
}

static void emit_hr(const char *name, HRESULT hr, LPCWSTR arg)
{
    char line[600], warg[400];
    warg[0] = 0;
    if (arg) WideCharToMultiByte(CP_ACP, 0, arg, -1, warg, sizeof(warg), NULL, NULL);
    wsprintfA(line, "%s=0x%08lx %s", name, (unsigned long)hr, warg);
    emit(line);
}

/* Split the command line into at most 8 arguments (quotes group words). */
static int split(LPWSTR s, LPWSTR *argv, int max)
{
    int n = 0;
    while (*s && n < max) {
        while (*s == L' ' || *s == L'\t') s++;
        if (!*s) break;
        if (*s == L'"') {
            argv[n++] = ++s;
            while (*s && *s != L'"') s++;
        } else {
            argv[n++] = s;
            while (*s && *s != L' ' && *s != L'\t') s++;
        }
        if (*s) *s++ = 0;
    }
    return n;
}

static int enum_count;

/* Microseconds between two counter values, without 64-bit division (no C runtime here). */
static unsigned long elapsed_us(LONGLONG ticks, LONGLONG freq)
{
    while (freq > 0x100000 || ticks > 0x7fffffff) {
        freq >>= 1;
        ticks >>= 1;
    }
    return (unsigned long)MulDiv((int)ticks, 1000000, (int)freq);
}

static LRESULT CALLBACK perf_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* Average cost of the non-client rendering path: n forced frame repaints (RDW_FRAME|RDW_UPDATENOW,
   painted synchronously on this thread) and n frame-changing resizes, timed with the performance counter. */
static HRESULT perf(int n)
{
    static WNDCLASSW wc;
    HWND hwnd;
    LARGE_INTEGER f, t0, t1, t2;
    MSG msg;
    int i;
    char line[200];
    wc.lpfnWndProc = perf_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"XP25AeroPerf";
    RegisterClassW(&wc);
    hwnd = CreateWindowExW(0, wc.lpszClassName, L"XP25 Aero performance probe", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                           40, 40, 420, 300, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) {
        emit("XP25_AERO_PERF=no_window");
        return E_FAIL;
    }
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    if (!QueryPerformanceFrequency(&f) || f.QuadPart <= 0) {
        emit("XP25_AERO_PERF=no_counter");
        DestroyWindow(hwnd);
        return E_FAIL;
    }
    QueryPerformanceCounter(&t0);
    for (i = 0; i < n; i++)
        RedrawWindow(hwnd, NULL, NULL, RDW_FRAME | RDW_INVALIDATE | RDW_UPDATENOW);
    QueryPerformanceCounter(&t1);
    for (i = 0; i < n; i++) {
        SetWindowPos(hwnd, NULL, 0, 0, 420 + (i & 1) * 40, 300 + (i & 1) * 30,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        UpdateWindow(hwnd);
    }
    QueryPerformanceCounter(&t2);
    wsprintfA(line, "XP25_AERO_PERF=frame_us:%lu resize_us:%lu n:%d",
              elapsed_us(t1.QuadPart - t0.QuadPart, f.QuadPart) / (unsigned long)n,
              elapsed_us(t2.QuadPart - t1.QuadPart, f.QuadPart) / (unsigned long)n, n);
    emit(line);
    DestroyWindow(hwnd);
    return S_OK;
}

static void mem(void)
{
    MEMORYSTATUS ms;
    char line[200];
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatus(&ms);
    wsprintfA(line, "XP25_AERO_MEM=commit_kb:%lu avail_phys_kb:%lu",
              (unsigned long)((ms.dwTotalPageFile - ms.dwAvailPageFile) / 1024), (unsigned long)(ms.dwAvailPhys / 1024));
    emit(line);
}

static BOOL CALLBACK on_theme(int type, LPCWSTR name, LPCWSTR display, LPCWSTR tooltip, int index, LPARAM lparam)
{
    (void)type; (void)tooltip; (void)index; (void)lparam;
    emitw("XP25_AERO_ENUM ", name, display ? display : L"", NULL);
    enum_count++;
    return TRUE;
}

static HRESULT identity(void)
{
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID admins;
    BOOL member = FALSE;
    WCHAR name[256];
    DWORD count = 256;
    if (!GetUserNameW(name, &count) ||
        !AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins))
        return E_FAIL;
    if (!CheckTokenMembership(NULL, admins, &member)) {
        FreeSid(admins);
        return E_FAIL;
    }
    FreeSid(admins);
    emitw(member ? "XP25_AERO_IDENTITY=admin|" : "XP25_AERO_IDENTITY=standard|", name, NULL, NULL);
    return S_OK;
}

static HWND pinball_window;

static BOOL CALLBACK find_pinball(HWND hwnd, LPARAM unused)
{
    WCHAR title[256];
    int i, n;
    (void)unused;
    if (!IsWindowVisible(hwnd)) return TRUE;
    n = GetWindowTextW(hwnd, title, 256);
    for (i = 0; i + 7 <= n; i++) {
        if (title[i] == L'P' && title[i+1] == L'i' && title[i+2] == L'n' &&
            title[i+3] == L'b' && title[i+4] == L'a' && title[i+5] == L'l' && title[i+6] == L'l') {
            pinball_window = hwnd;
            return FALSE;
        }
    }
    return TRUE;
}

static HRESULT display(BOOL changes_only)
{
    static DEVMODEW mode;
    static char previous[400];
    RECT rect = {0, 0, 0, 0};
    DWORD pid = 0;
    LONG style = 0;
    char line[400];
    mode.dmSize = sizeof(mode);
    if (!EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &mode)) {
        emit("XP25_AERO_DISPLAY=no_mode");
        return E_FAIL;
    }
    pinball_window = NULL;
    EnumWindows(find_pinball, 0);
    if (pinball_window) {
        if (!GetWindowRect(pinball_window, &rect)) return E_FAIL;
        GetWindowThreadProcessId(pinball_window, &pid);
        style = GetWindowLongW(pinball_window, GWL_STYLE);
    }
    wsprintfA(line, "XP25_AERO_DISPLAY=width:%lu height:%lu bpp:%lu pinball:%u left:%ld top:%ld right:%ld bottom:%ld style:%08lx pid:%lu",
              mode.dmPelsWidth, mode.dmPelsHeight, mode.dmBitsPerPel, pinball_window != NULL,
              rect.left, rect.top, rect.right, rect.bottom, (unsigned long)style, pid);
    if (!changes_only || lstrcmpA(previous, line)) {
        emit(line);
        lstrcpyA(previous, line);
    }
    return S_OK;
}

static HRESULT watch_display(void)
{
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, L"XP25AeroDisplayStop");
    DWORD started = GetTickCount();
    HRESULT hr = S_OK;
    if (!stop) return E_FAIL;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(stop);
        emit("XP25_AERO_WATCH=already_running");
        return E_FAIL;
    }
    FreeConsole();
    emit("XP25_AERO_WATCH=started");
    do {
        hr = display(TRUE);
        if (FAILED(hr)) break;
    } while (WaitForSingleObject(stop, 500) == WAIT_TIMEOUT && GetTickCount() - started < 1800000);
    emit("XP25_AERO_WATCH=done");
    CloseHandle(stop);
    return hr;
}

void WINAPI ProbeMain(void)
{
    LPWSTR argv[8];
    int argc = split(GetCommandLineW(), argv, 8);
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    HRESULT hr = E_INVALIDARG;
    WCHAR root[MAX_PATH], file[MAX_PATH], color[MAX_PATH], size[MAX_PATH];
    char line[64];

    if (!ux) {
        emit("XP25_AERO_PROBE=no_uxtheme");
        ExitProcess(1);
    }
    if (argc >= 3 && !lstrcmpiW(argv[1], L"check")) {
        CHECK_FN f = (CHECK_FN)GetProcAddress(ux, MAKEINTRESOURCEA(29));
        hr = f ? f(argv[2]) : E_NOTIMPL;
        emit_hr("XP25_AERO_CHECK", hr, argv[2]);
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"enum")) {
        ENUM_FN f = (ENUM_FN)GetProcAddress(ux, MAKEINTRESOURCEA(8));
        GetWindowsDirectoryW(root, MAX_PATH);
        lstrcatW(root, L"\\Resources\\Themes");
        enum_count = 0;
        hr = f ? f(root, on_theme, 0) : E_NOTIMPL;
        wsprintfA(line, "XP25_AERO_ENUM_COUNT=%d", enum_count);
        emit(line);
        emit_hr("XP25_AERO_ENUM_RESULT", hr, NULL);
    } else if (argc >= 5 && !lstrcmpiW(argv[1], L"apply")) {
        SETSTYLE_FN f = (SETSTYLE_FN)GetProcAddress(ux, MAKEINTRESOURCEA(65));
        hr = f ? f(argv[2], argv[3], argv[4], 0) : E_NOTIMPL;
        emit_hr("XP25_AERO_APPLY", hr, argv[2]);
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"classic")) {
        APPLY_FN f = (APPLY_FN)GetProcAddress(ux, MAKEINTRESOURCEA(4));
        hr = f ? f(NULL, 0, NULL) : E_NOTIMPL;
        emit_hr("XP25_AERO_CLASSIC", hr, NULL);
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"current")) {
        /* GetCurrentThemeName answers ERROR_NOT_FOUND in this console process; the user's choice is
           what the Themes service keeps in HKCU\...\ThemeManager (ThemeActive, DllName, ColorName, SizeName). */
        HKEY key;
        DWORD type, cb;
        WCHAR active[8];
        file[0] = color[0] = size[0] = active[0] = 0;
        hr = HRESULT_FROM_WIN32(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\ThemeManager",
                                              0, KEY_READ, &key));
        if (SUCCEEDED(hr)) {
            cb = sizeof(active); RegQueryValueExW(key, L"ThemeActive", NULL, &type, (BYTE *)active, &cb);
            cb = sizeof(file); RegQueryValueExW(key, L"DllName", NULL, &type, (BYTE *)file, &cb);
            cb = sizeof(color); RegQueryValueExW(key, L"ColorName", NULL, &type, (BYTE *)color, &cb);
            cb = sizeof(size); RegQueryValueExW(key, L"SizeName", NULL, &type, (BYTE *)size, &cb);
            RegCloseKey(key);
            emitw(active[0] == L'1' ? "XP25_AERO_CURRENT=active|" : "XP25_AERO_CURRENT=inactive|", file, color, size);
        } else {
            emit_hr("XP25_AERO_CURRENT", hr, NULL);
        }
    } else if (argc >= 3 && !lstrcmpiW(argv[1], L"perf")) {
        int n = 0;
        LPCWSTR s = argv[2];
        while (*s >= L'0' && *s <= L'9' && n <= 10000) n = n * 10 + (*s++ - L'0');
        if (*s || n < 1 || n > 10000) emit("XP25_AERO_PERF=invalid_count");
        else hr = perf(n);
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"mem")) {
        mem();
        hr = S_OK;
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"identity")) {
        hr = identity();
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"display")) {
        hr = display(FALSE);
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"watch-display")) {
        hr = watch_display();
    } else if (argc >= 2 && !lstrcmpiW(argv[1], L"stop-display")) {
        HANDLE stop = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"XP25AeroDisplayStop");
        hr = stop && SetEvent(stop) ? S_OK : E_FAIL;
        if (stop) CloseHandle(stop);
        emit_hr("XP25_AERO_WATCH_STOP", hr, NULL);
    } else {
        emit("XP25_AERO_PROBE=usage");
    }
    ExitProcess((UINT)hr);
}
