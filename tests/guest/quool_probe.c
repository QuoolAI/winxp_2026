/* Native XP25 guest observer and optional integration fixture. */
#include <winsock2.h>
#include <windows.h>
#include "../../components/quoolai/developer.h"
#include <shlobj.h>
#include <psapi.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../components/quoolai/integration.h"

static void emit(const char *line)
{
    HANDLE port;
    DWORD sent;
    unsigned attempt;
    for (attempt = 0; attempt < 8; ++attempt) {
        port = CreateFileA("COM1", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(25);
    }
    if (port == INVALID_HANDLE_VALUE) return;
    WriteFile(port, line, lstrlenA(line), &sent, NULL);
    CloseHandle(port);
}

static BOOL CALLBACK notepad_edit(HWND window, LPARAM unused)
{
    char name[32], line[160];
    RECT rect;
    (void)unused;
    if (IsWindowVisible(window) && GetClassNameA(window, name, sizeof name) &&
        !lstrcmpiA(name, "Edit") && GetWindowRect(window, &rect)) {
        wsprintfA(line, "QUOOL_NOTEPAD_EDIT x=%d y=%d\r\n",
                  (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
        emit(line);
        return FALSE;
    }
    return TRUE;
}

static BOOL CALLBACK display_control(HWND window, LPARAM unused)
{
    char name[50], line[220];
    RECT rect;
    int id = GetDlgCtrlID(window);
    (void)unused;
    if ((id == 1808 || id == 1807) && IsWindowVisible(window) &&
        GetClassNameA(window, name, sizeof name) && GetWindowRect(window, &rect)) {
        wsprintfA(line, "QUOOL_DISPLAY id=%d class=%s x=%d y=%d\r\n",
                  id, name, (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
        emit(line);
    }
    return TRUE;
}

static void mock_server(void)
{
    const char response[] = "{\"choices\":[{\"message\":{\"content\":\"Verified test response for Windows help.\"}}]}";
    WSADATA data;
    SOCKET server, client;
    HANDLE received;
    struct sockaddr_in addr;
    char input[8192], answer[512], *body, *length;
    int bytes, n, content_length, total;
    DWORD timeout = 2500;
    received = CreateSemaphoreW(NULL, 0, LONG_MAX, L"XP25.QuoolAI.TestRequests");
    if (!received) return;
    if (WSAStartup(MAKEWORD(2, 2), &data)) {
        CloseHandle(received);
        return;
    }
    server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server == INVALID_SOCKET) goto cleanup;
    ZeroMemory(&addr, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(11434);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server, (struct sockaddr *)&addr, sizeof addr) || listen(server, 2)) goto close_server;
    emit("QUOOL_MOCK_READY\r\n");
    while ((client = accept(server, NULL, NULL)) != INVALID_SOCKET) {
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
        bytes = 0;
        while ((n = recv(client, input + bytes, sizeof(input) - bytes - 1, 0)) > 0) {
            bytes += n;
            input[bytes] = 0;
            body = strstr(input, "\r\n\r\n");
            if (!body) continue;
            length = strstr(input, "Content-Length:");
            if (!length) break;
            content_length = atoi(length + 15);
            if (bytes - (body + 4 - input) < content_length) continue;
            if (!strncmp(input, "POST /v1/chat/completions ", sizeof("POST /v1/chat/completions ") - 1) &&
                strstr(body, "gpt-4.1-mini") && strstr(body, "XP25") &&
                !strstr(input, "Authorization:") && !strstr(body, "quool_probe") &&
                !strstr(body, "Display Properties secret marker")) {
                ReleaseSemaphore(received, 1, NULL);
                Sleep(900);
                total = wsprintfA(answer, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    "Content-Length: %d\r\nConnection: close\r\n\r\n%s", sizeof response - 1, response);
                send(client, answer, total, 0);
            } else {
                emit("QUOOL_MOCK_REQUEST_REJECTED\r\n");
            }
            break;
        }
        closesocket(client);
    }
close_server:
    closesocket(server);
cleanup:
    WSACleanup();
    CloseHandle(received);
}

static void mock_config(BOOL live)
{
    char path[MAX_PATH];
    if (FAILED(SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, path)) ||
        strlen(path) + 24 >= sizeof path) return;
    lstrcatA(path, "\\QuoolAI");
    CreateDirectoryA(path, NULL);
    lstrcatA(path, "\\settings.ini");
    if (WritePrivateProfileStringA("AI", "Endpoint", live ? "https://10.0.2.100:11434/v1/chat/completions" : "http://127.0.0.1:11434/v1/chat/completions", path) &&
        WritePrivateProfileStringA("AI", "Model", live ? "xp25-local" : "gpt-4.1-mini", path) &&
        WritePrivateProfileStringA("AI", "Enabled", "1", path))
        emit("QUOOL_MOCK_CONFIGURED\r\n");
}

static void caption_position(HWND root, const char *class_name)
{
    HWND w = NULL;
    RECT r;
    POINT p;
    char line[128];
    while ((w = FindWindowExW(NULL,w,L"XP25.QuoolAI.Caption",NULL)) != NULL) {
        if ((HWND)GetPropW(w,L"XP25.QuoolAI.Frame") != root) continue;
        if (!IsWindowVisible(w) || !GetWindowRect(w, &r)) continue;
        p.x = (r.left + r.right) / 2; p.y = (r.top + r.bottom) / 2;
        if (WindowFromPoint(p) != w) continue;
        wsprintfA(line, "QUOOL_CAPTION %s x=%d y=%d\r\n", class_name, p.x, p.y);
        emit(line);
        return;
    }
}

static void watch(void)
{
    HWND window, foreground;
    char window_class[48], title[120], last_title[120] = "", source[240], last_source[240] = "", line[500];
    HANDLE process;
    PROCESS_MEMORY_COUNTERS memory;
    DWORD pid, handles;
    BOOL shown = FALSE, highlighted = FALSE, visible;
    DWORD last_display = 0;
    unsigned requests = 0;
    HANDLE received = NULL;
    RECT rect, previous_rect;
    HWND previous_foreground = NULL, selected = NULL;
    HANDLE unique = CreateMutexW(NULL, FALSE, L"XP25.QuoolAI.TestObserver");
    if (!unique || GetLastError() == ERROR_ALREADY_EXISTS) return;
    SetRectEmpty(&previous_rect);
    emit("QUOOL_WATCH_READY\r\n");
    for (;;) {
        HWND broker = FindWindowExW(HWND_MESSAGE, NULL, L"XP25.QuoolAI.Broker.1", NULL);
        HWND selection = broker ? (HWND)GetPropW(broker, L"XP25.QuoolAI.Selection") : NULL;
        if (selection != selected) emit(selection ? "QUOOL_SELECTION_ARMED\r\n" : "QUOOL_SELECTION_ENDED\r\n");
        selected = selection;
        window = FindWindowA("#32770", "QuoolAI");
        if (window && IsWindowVisible(window)) {
            GetDlgItemTextA(window, 200, title, sizeof title);
            GetDlgItemTextA(window, 201, source, sizeof source);
            if (!shown || strcmp(title, last_title) || strcmp(source, last_source)) {
                wsprintfA(line, "QUOOL_ARTICLE title=%s | source=%s\r\n", title, source);
                emit(line);
                lstrcpyA(last_title, title);
                lstrcpyA(last_source, source);
                if (GetWindowRect(GetDlgItem(window, IDCANCEL), &rect)) {
                    wsprintfA(line, "QUOOL_CLOSE x=%d y=%d\r\n",
                              (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
                    emit(line);
                }
                if (GetWindowRect(GetDlgItem(window, 207), &rect)) {
                    wsprintfA(line, "QUOOL_ASK x=%d y=%d\r\n",
                              (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2);
                    emit(line);
                }
                GetWindowThreadProcessId(window, &pid);
                process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
                if (process) {
                    memory.cb = sizeof memory;
                    if (GetProcessMemoryInfo(process, &memory, sizeof memory) && GetProcessHandleCount(process, &handles)) {
                        wsprintfA(line, "QUOOL_RESOURCES working_set=%lu handles=%lu gdi=%lu user=%lu\r\n",
                            (unsigned long)memory.WorkingSetSize, handles, GetGuiResources(process, GR_GDIOBJECTS),
                            GetGuiResources(process, GR_USEROBJECTS));
                        emit(line);
                    }
                    CloseHandle(process);
                }
            }
            shown = TRUE;
        } else if (shown) {
            emit("QUOOL_ARTICLE_HIDDEN\r\n");
            shown = FALSE;
        }
        window = FindWindowA("XP25.QuoolAI.Outline", NULL);
        visible = window && IsWindowVisible(window);
        if (visible && GetWindowRect(window, &rect)) {
            if (!highlighted || !EqualRect(&rect, &previous_rect)) {
                previous_rect = rect;
                wsprintfA(line, "QUOOL_HIGHLIGHT x=%d y=%d width=%d height=%d\r\n",
                          rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top);
                emit(line);
            }
        } else if (highlighted) emit("QUOOL_HIGHLIGHT_HIDDEN\r\n");
        highlighted = visible;
        foreground = GetForegroundWindow();
        visible = foreground && GetClassNameA(foreground, window_class, sizeof window_class);
        if (visible && previous_foreground != foreground && !strcmp(window_class, "Notepad"))
            EnumChildWindows(foreground, notepad_edit, 0);
        if (visible && (!strcmp(window_class, "Notepad") || !strcmp(window_class, "#32770") ||
            !strcmp(window_class, "XP25.QuoolAI.TestFixture")) && GetTickCount()/100 % 6 == 0)
            caption_position(foreground, window_class);
        previous_foreground = foreground;
        visible = visible && !strcmp(window_class, "#32770") &&
                  GetWindowTextA(foreground, title, sizeof title) && !strcmp(title, "Display Properties");
        if (visible && (!last_display || GetTickCount() - last_display > 1500)) {
            EnumChildWindows(foreground, display_control, 0);
            last_display = GetTickCount();
        }
        if (!visible) last_display = 0;
        if (!received)
            received = OpenSemaphoreW(SYNCHRONIZE, FALSE, L"XP25.QuoolAI.TestRequests");
        if (received) {
            while (WaitForSingleObject(received, 0) == WAIT_OBJECT_0) requests++;
            if (requests && GetTickCount() / 200 % 8 == 0) {
                wsprintfA(line, "QUOOL_MOCK_COUNT=%u\r\n", requests);
                emit(line);
            }
        }
        Sleep(100);
    }
}

static int off_desktop(void)
{
    STARTUPINFOW startup;
    PROCESS_INFORMATION child;
    DWORD code = 0;
    WCHAR desktop_name[] = L"WinSta0\\QuoolAITest";
    WCHAR command[] = L"QuoolAI.exe --resident";
    HDESK desktop = CreateDesktopW(L"QuoolAITest", NULL, NULL, 0,
                                   DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS,
                                   NULL);
    if (!desktop) return 1;
    ZeroMemory(&startup, sizeof startup);
    startup.cb = sizeof startup;
    startup.lpDesktop = desktop_name;
    if (CreateProcessW(L"C:\\WINDOWS\\QuoolAI.exe", command, NULL, NULL, FALSE, 0,
                       NULL, NULL, &startup, &child)) {
        if (WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0)
            GetExitCodeProcess(child.hProcess, &code);
        else
            TerminateProcess(child.hProcess, 1);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    CloseDesktop(desktop);
    emit(code == 2 ? "QUOOL_OFF_DESKTOP_REJECTED\r\n" : "QUOOL_OFF_DESKTOP_FAILED\r\n");
    return code == 2 ? 0 : 1;
}

static BOOL password_fixture, registered_fixture;

static LRESULT CALLBACK fixture(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    LPHELPINFO help;
    HWND item;
    switch (message) {
    case WM_CREATE:
        CreateWindowW(L"Button", L"Test button", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 25, 30, 140, 32,
                      window, (HMENU)41, GetModuleHandleW(NULL), NULL);
        CreateWindowW(L"Edit", L"", WS_CHILD | WS_VISIBLE | WS_BORDER |
                      (password_fixture ? ES_PASSWORD : 0), 25, 80, 140, 24,
                      window, (HMENU)42, GetModuleHandleW(NULL), NULL);
        if (registered_fixture) {
            if (!QuoolAI_RegisterDescription(GetDlgItem(window,41),7001,L"Fixture validation",
                    L"Validate the current fixture without changing any settings.",L"Check the test input."))
                return -1;
        } else SetWindowContextHelpId(GetDlgItem(window, 41), 7001);
        return 0;
    case WM_SYSCOMMAND:
        if ((wparam & 0xfff0) == SC_CONTEXTHELP && QuoolAI_RequestHelp(window, NULL)) {
            emit("QUOOL_FIXTURE_CAPTION\r\n");
            return 0;
        }
        break;
    case WM_HELP:
        help = (LPHELPINFO)lparam;
        item = help && help->iContextType == HELPINFO_WINDOW ? (HWND)help->hItemHandle : NULL;
        if (QuoolAI_RequestHelp(window, item ? item : window)) {
            emit("QUOOL_FIXTURE_F1\r\n");
            return 0;
        }
        emit("QUOOL_FIXTURE_LEGACY\r\n");
        return 0;
    case WM_COMMAND:
        if (LOWORD(wparam) == 41 && HIWORD(wparam) == BN_CLICKED) emit("QUOOL_FIXTURE_ACTIVATED\r\n");
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR args, int show)
{
    WNDCLASSW wc;
    MSG msg;
    HWND window;
    (void)previous;
    (void)show;
    if (!lstrcmpW(args,L"--frame-cases")) {
        extern int quool_frame_cases(void);
        return quool_frame_cases();
    }
    if (!lstrcmpW(args, L"--off-desktop")) return off_desktop();
    if (!lstrcmpW(args, L"--watch")) {
        watch();
        return 0;
    }
    if (!lstrcmpW(args, L"--mock")) {
        mock_server();
        return 0;
    }
    if (!lstrcmpW(args, L"--mock-config") || !lstrcmpW(args,L"--live-config")) {
        mock_config(!lstrcmpW(args,L"--live-config"));
        return 0;
    }
    registered_fixture = !lstrcmpW(args,L"--registered");
    password_fixture = !lstrcmpW(args, L"--credential");
    ZeroMemory(&wc, sizeof wc);
    wc.hInstance = instance;
    wc.lpfnWndProc = fixture;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"XP25.QuoolAI.TestFixture";
    if (!RegisterClassW(&wc)) return 1;
    window = CreateWindowExW(WS_EX_CONTEXTHELP, wc.lpszClassName, L"QuoolAI integration fixture",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, 80, 80, 350, 220, NULL, NULL, instance, NULL);
    if (!window) return 1;
    ShowWindow(window, SW_SHOWNORMAL);
    {
        TITLEBARINFO bar;
        RECT button;
        int x, y;
        char line[200];
        bar.cbSize = sizeof bar;
        GetWindowRect(GetDlgItem(window, 41), &button);
        wsprintfA(line, "QUOOL_FIXTURE_BUTTON x=%d y=%d\r\n",
                  (button.left + button.right) / 2, (button.top + button.bottom) / 2);
        emit(line);
        if (GetTitleBarInfo(window, &bar)) {
            y = (bar.rcTitleBar.top + bar.rcTitleBar.bottom) / 2;
            for (x = bar.rcTitleBar.right - 1; x >= bar.rcTitleBar.right - 100; --x) {
                if (SendMessageW(window, WM_NCHITTEST, 0, MAKELPARAM(x, y)) == HTHELP) {
                    wsprintfA(line, "QUOOL_FIXTURE_HELP x=%d y=%d\r\n", x - 3, y);
                    emit(line);
                    break;
                }
            }
        }
    }
    SetFocus(GetDlgItem(window, 41));
    emit("QUOOL_FIXTURE_READY\r\n");
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
