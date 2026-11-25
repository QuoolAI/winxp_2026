/* XP25 Aero: visual-style operations in the guest, each reported as one line on COM1
   (and appended to C:\xp25\aero-probe.log).

     aero_probe check <path>                  CheckThemeSignature (uxtheme #29): XP25_AERO_CHECK=<hr> <path>
     aero_probe enum                          EnumThemes over %SystemRoot%\Resources\Themes (#8):
                                              XP25_AERO_ENUM <file>|<display name>, then XP25_AERO_ENUM_COUNT=<n>
     aero_probe apply <path> <color> <size>   SetSystemVisualStyle (SP3 #65, four arguments, ret 0x10)
     aero_probe classic                       ApplyTheme(NULL, 0, NULL) (#4): Windows Classic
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

static BOOL CALLBACK on_theme(int type, LPCWSTR name, LPCWSTR display, LPCWSTR tooltip, int index, LPARAM lparam)
{
    (void)type; (void)tooltip; (void)index; (void)lparam;
    emitw("XP25_AERO_ENUM ", name, display ? display : L"", NULL);
    enum_count++;
    return TRUE;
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
    } else {
        emit("XP25_AERO_PROBE=usage");
    }
    ExitProcess((UINT)hr);
}
