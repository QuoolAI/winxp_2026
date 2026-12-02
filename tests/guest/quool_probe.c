/* Native XP25 guest observer and optional integration fixture. */
#include <winsock2.h>
#include <windows.h>
#include "../../components/quoolai/developer.h"
#include <shlobj.h>
#include <dlgs.h>
#include <psapi.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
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
    HANDLE ready = NULL, received;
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
    ready = CreateEventW(NULL, TRUE, TRUE, L"XP25.QuoolAI.TestListener");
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
    if (ready) CloseHandle(ready);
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

static void report_position(HWND control, const char *label)
{
    RECT rect;
    char line[160];
    if (!control || !IsWindowVisible(control) || !GetWindowRect(control,&rect)) return;
    wsprintfA(line,"%s x=%d y=%d\r\n",label,(rect.left+rect.right)/2,(rect.top+rect.bottom)/2);
    emit(line);
}

/* The test observer owns these child processes. Launching them from a test-only
   hotkey avoids typing into the hardware wizard if it appears during startup. */
static BOOL CALLBACK activate_probe_child(HWND w, LPARAM process)
{
    DWORD pid;
    GetWindowThreadProcessId(w,&pid);
    if (pid==(DWORD)process && IsWindowVisible(w) && !GetWindow(w,GW_OWNER)) {
        ShowWindow(w,SW_RESTORE);
        SetForegroundWindow(w);
        return FALSE;
    }
    return TRUE;
}

static BOOL CALLBACK minimize_fixture(HWND w, LPARAM process)
{
    WCHAR name[48];
    DWORD pid;
    GetWindowThreadProcessId(w, &pid);
    if (pid == (DWORD)process && GetClassNameW(w, name, ARRAYSIZE(name)) &&
        !lstrcmpW(name, L"XP25.QuoolAI.TestFixture")) ShowWindow(w, SW_MINIMIZE);
    return TRUE;
}

static void prepare_child(unsigned id)
{
    static PROCESS_INFORMATION children[11];
    static const WCHAR *const programs[]={NULL,L"notepad.exe",L"C:\\xp25\\quool_lab_probe.exe",NULL,
        L"control.exe",L"C:\\xp25\\quool_lab_probe.exe",L"C:\\xp25\\quool_lab_probe.exe",L"C:\\xp25\\quool_lab_probe.exe",
        L"C:\\Program Files\\XP25Browser\\XP25Browser.exe",L"D:\\aero_probe.exe",L"D:\\aero_probe.exe"};
    static const WCHAR *const arguments[]={NULL,L"",L" --list-items",NULL,L" desk.cpl,,4",L"",L" --registered",L" --credential", L"", L" classic",
        L" apply C:\\WINDOWS\\Resources\\Themes\\XP25Aero\\XP25Aero.msstyles Aero NormalSize"};
    PROCESS_INFORMATION *child;
    STARTUPINFOW startup;
    WCHAR path[MAX_PATH], args[MAX_PATH+32];
    HWND existing;
    unsigned i;
    char diagnostic[96];
    if (id>=ARRAYSIZE(programs) || !programs[id]) return;
    wsprintfA(diagnostic,"QUOOL_LAB_LAUNCH id=%u\r\n",id);
    emit(diagnostic);
    for (i = 0; i < ARRAYSIZE(children); ++i) {
        if (i != id && (i == 2 || (i >= 5 && i <= 7)) && children[i].hProcess &&
            WaitForSingleObject(children[i].hProcess, 0) == WAIT_TIMEOUT)
            EnumWindows(minimize_fixture, (LPARAM)children[i].dwProcessId);
    }
    child=children+id;
    if (id==4 && (existing=FindWindowW(L"#32770",L"Display Properties"))!=NULL) {
        ShowWindow(existing,SW_RESTORE); SetForegroundWindow(existing); return;
    }
    if (child->hProcess) {
        if (WaitForSingleObject(child->hProcess,0)==WAIT_TIMEOUT) {
            EnumWindows(activate_probe_child,(LPARAM)child->dwProcessId);
            return;
        }
        CloseHandle(child->hProcess);
        child->hProcess=NULL;
    }
    if (wcschr(programs[id],L':')) {
        lstrcpyW(path,programs[id]);
    } else {
        UINT n=GetSystemDirectoryW(path,MAX_PATH);
        if (!n || n>MAX_PATH-16) return;
        lstrcatW(path,L"\\"); lstrcatW(path,programs[id]);
    }
    wsprintfW(args,L"\"%s\"%s",path,arguments[id]);
    ZeroMemory(&startup,sizeof startup);
    startup.cb=sizeof startup;
    if (CreateProcessW(path,args,NULL,NULL,FALSE,0,NULL,NULL,&startup,child)) {
        WaitForInputIdle(child->hProcess,5000);
        EnumWindows(activate_probe_child,(LPARAM)child->dwProcessId);
        CloseHandle(child->hThread);
    } else {
        wsprintfA(diagnostic,"QUOOL_LAB_LAUNCH_FAILED id=%u error=%lu\r\n",id,GetLastError());
        emit(diagnostic);
    }
}

static void report_theme(unsigned requested)
{
    HKEY key;
    WCHAR active[8] = {0}, style[MAX_PATH] = {0}, expanded[MAX_PATH], win[MAX_PATH];
    DWORD type, n = sizeof active;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\ThemeManager",
            0,KEY_QUERY_VALUE,&key)) return;
    if (!RegQueryValueExW(key,L"ThemeActive",NULL,&type,(BYTE *)active,&n) && n >= 2*sizeof(WCHAR) &&
        n <= sizeof active && !active[n/sizeof(WCHAR)-1]) {
        if (requested==9 && !lstrcmpW(active,L"0")) emit("QUOOL_THEME_CLASSIC\r\n");
        n=sizeof style;
        if (requested==10 && !lstrcmpW(active,L"1") &&
            !RegQueryValueExW(key,L"DllName",NULL,&type,(BYTE *)style,&n) && n>=sizeof(WCHAR) &&
            n<=sizeof style && !style[n/sizeof(WCHAR)-1] && GetWindowsDirectoryW(win,MAX_PATH) && lstrlenW(win)<MAX_PATH-55) {
            DWORD size=ExpandEnvironmentStringsW(style,expanded,MAX_PATH);
            lstrcatW(win,L"\\Resources\\Themes\\XP25Aero\\XP25Aero.msstyles");
            if (size && size<=MAX_PATH && !lstrcmpiW(win,expanded)) emit("QUOOL_THEME_AERO\r\n");
        }
    }
    RegCloseKey(key);
}

static void watch(BOOL lock_test, BOOL controls_test)
{
    HWND window, foreground;
    char window_class[48], title[120], last_title[120] = "", source[240], last_source[240] = "", line[500];
    HANDLE process;
    PROCESS_MEMORY_COUNTERS memory;
    DWORD pid, handles;
    BOOL shown = FALSE, highlighted = FALSE, visible;
    DWORD last_display = 0, last_listener = 0, last_notepad = 0;
    DWORD last_lock = 0, last_file = 0;
    DWORD last_menu=0,last_browser=0,last_wizard=0,last_fixture=0,last_system=0;
    unsigned requests = 0, requested_theme = 0;
    DWORD last_shell = 0;
    HANDLE received = NULL;
    RECT rect, previous_rect;
    HWND previous_foreground = NULL, selected = NULL;
    HANDLE unique = CreateMutexW(NULL, FALSE, L"XP25.QuoolAI.TestObserver");
    if (!unique || GetLastError() == ERROR_ALREADY_EXISTS) return;
    {
        if (!RegisterHotKey(NULL,1,MOD_CONTROL|MOD_ALT,VK_F8) ||
            !RegisterHotKey(NULL,2,MOD_CONTROL|MOD_ALT,VK_F9) ||
            !RegisterHotKey(NULL,3,MOD_CONTROL|MOD_ALT,VK_F10) ||
            !RegisterHotKey(NULL,4,MOD_CONTROL|MOD_ALT,VK_F2) ||
            !RegisterHotKey(NULL,5,MOD_CONTROL|MOD_ALT,VK_F3) ||
            !RegisterHotKey(NULL,6,MOD_CONTROL|MOD_ALT,VK_F4) ||
            !RegisterHotKey(NULL,7,MOD_CONTROL|MOD_ALT,VK_F5) ||
            !RegisterHotKey(NULL,8,MOD_CONTROL|MOD_ALT,VK_F11) ||
            !RegisterHotKey(NULL,9,MOD_CONTROL|MOD_SHIFT,VK_F8) ||
            !RegisterHotKey(NULL,10,MOD_CONTROL|MOD_SHIFT,VK_F9)) return;
    }
    SetRectEmpty(&previous_rect);
    emit("QUOOL_TEST_LAUNCH_KEYS\r\n");
    emit("QUOOL_TEST_ACTIVE_TARGETS\r\n");
    emit("QUOOL_TEST_THEME_KEYS\r\n");
    emit("QUOOL_TEST_START_MENU\r\n");
    emit("QUOOL_WATCH_READY\r\n");
    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg,NULL,WM_HOTKEY,WM_HOTKEY,PM_REMOVE)) {
            if (msg.wParam==3) {
                HWND popup=FindWindowW(L"#32770",L"QuoolAI");
                if (popup && GetDlgItem(popup,200) && GetDlgItem(popup,207) && IsWindowVisible(popup))
                    PostMessageW(popup,WM_CLOSE,0,0);
                else emit("QUOOL_TEST_POPUP_CLOSED\r\n");
            } else {
                if (msg.wParam==9 || msg.wParam==10) requested_theme=(unsigned)msg.wParam;
                prepare_child((unsigned)msg.wParam);
            }
        }
        HWND broker = FindWindowExW(HWND_MESSAGE, NULL, L"XP25.QuoolAI.Broker.1", NULL);
        HWND selection = broker ? (HWND)GetPropW(broker, L"XP25.QuoolAI.Selection") : NULL;
        if (selection != selected) emit(selection ? "QUOOL_SELECTION_ARMED\r\n" : "QUOOL_SELECTION_ENDED\r\n");
        selected = selection;
        window = FindWindowA("#32770", "QuoolAI");
        if (lock_test && GetTickCount()-last_lock>=1200) {
            if (broker && !selection && (!window || !IsWindowVisible(window)))
                emit("QUOOL_LOCK_IDLE_NO_ARTICLE\r\n");
            last_lock=GetTickCount();
        }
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
        if (GetTickCount()-last_shell>650) {
            HWND menu=FindWindowW(L"DV2ControlHost",NULL);
            if (menu && IsWindowVisible(menu)) emit("QUOOL_START_MENU_VISIBLE\r\n");
            if (requested_theme) report_theme(requested_theme);
            last_shell=GetTickCount();
        }
        foreground = GetForegroundWindow();
        visible = foreground && GetClassNameA(foreground, window_class, sizeof window_class);
        if (GetTickCount()-last_wizard>1500) {
            HWND wizard=FindWindowW(L"#32770",L"Found New Hardware Wizard");
            HWND cancel=wizard ? GetDlgItem(wizard,IDCANCEL) : NULL;
            char cls[16];
            if (cancel && IsWindowVisible(cancel) && IsWindowEnabled(cancel) &&
                GetClassNameA(cancel,cls,sizeof cls) && !lstrcmpiA(cls,"Button")) {
                PostMessageW(wizard,WM_COMMAND,MAKEWPARAM(IDCANCEL,BN_CLICKED),(LPARAM)cancel);
                emit("QUOOL_LAB_DISMISSED_HARDWARE_WIZARD\r\n");
            }
            last_wizard=GetTickCount();
        }
        if (visible && !strcmp(window_class,"XP25.QuoolAI.TestFixture") && GetTickCount()-last_fixture>700) {
            BOOL secret=(GetWindowLongW(GetDlgItem(foreground,42),GWL_STYLE)&ES_PASSWORD)!=0;
            report_position(GetDlgItem(foreground,41),secret ? "QUOOL_CREDENTIAL_ACTIVE" : "QUOOL_BUTTON_ACTIVE");
            last_fixture=GetTickCount();
        }
        if (controls_test && visible && !strncmp(window_class,"Chrome_WidgetWin_",16) && GetTickCount()-last_browser>=900) {
            WCHAR image[512];
            DWORD n;
            GetWindowThreadProcessId(foreground,&pid);
            process=OpenProcess(PROCESS_QUERY_INFORMATION,FALSE,pid);
            if (process) {
                static const WCHAR suffix[]=L"\\Supermium\\chrome.exe";
                n=GetProcessImageFileNameW(process,image,ARRAYSIZE(image));
                if (n>=ARRAYSIZE(suffix)-1 && n<ARRAYSIZE(image) && !_wcsicmp(image+n-(ARRAYSIZE(suffix)-1),suffix)) {
                    RECT client;
                    POINT center;
                    HWND under;
                    DWORD_PTR reply;
                    if (GetClientRect(foreground, &client)) {
                        center.x = (client.left + client.right) / 2;
                        center.y = (client.top + client.bottom) / 2;
                        ClientToScreen(foreground, &center);
                        under = WindowFromPoint(center);
                        if (under && GetAncestor(under, GA_ROOT) == foreground &&
                            SendMessageTimeoutW(under, WM_NULL, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 150, &reply)) {
                            wsprintfA(line, "QUOOL_BROWSER_TARGET x=%d y=%d\r\n", center.x, center.y);
                            emit(line);
                        }
                    }
                    report_position(foreground,"QUOOL_SUPERMIUM_FRAME");
                    caption_position(foreground,"Supermium");
                }
                CloseHandle(process);
            }
            last_browser=GetTickCount();
        }
        if (visible && !strcmp(window_class,"#32770") && GetTickCount()-last_file>=1000 &&
            GetDlgItem(foreground,cmb1) && GetWindowTextA(foreground,title,sizeof title) && !strcmp(title,"Open")) {
            HWND filename=GetDlgItem(foreground,cmb13);
            report_position(filename ? filename : GetDlgItem(foreground,edt1),"QUOOL_OPEN_FILENAME");
            report_position(GetDlgItem(foreground,cmb1),"QUOOL_OPEN_FILETYPE");
            last_file=GetTickCount();
        }
        if (controls_test && visible && !strcmp(window_class,"#32770") &&
            GetTickCount()-last_system>=900 && GetWindowTextA(foreground,title,sizeof title) &&
            !strcmp(title,"System Properties")) {
            HWND page=NULL, performance;
            while ((page=FindWindowExW(foreground,page,L"#32770",NULL))!=NULL) {
                performance=GetDlgItem(page,110);
                if (!performance || !IsWindowVisible(performance)) continue;
                report_position(performance,"QUOOL_SYSDM_PERFORMANCE");
                report_position(GetDlgItem(page,210),"QUOOL_SYSDM_PROFILES");
                report_position(GetDlgItem(page,150),"QUOOL_SYSDM_RECOVERY");
                break;
            }
            last_system=GetTickCount();
        }
        if (visible && !strcmp(window_class, "Notepad") &&
            (previous_foreground != foreground || GetTickCount() - last_notepad >= 900)) {
            EnumChildWindows(foreground, notepad_edit, 0);
            last_notepad = GetTickCount();
        }
        if (controls_test && visible && !strcmp(window_class,"Notepad") && GetTickCount()-last_menu>=500) {
            GUITHREADINFO g;
            HMENU menu=GetSubMenu(GetMenu(foreground),0);
            int i;
            g.cbSize=sizeof g;
            if (menu && GetGUIThreadInfo(GetWindowThreadProcessId(foreground,NULL),&g) &&
                g.hwndMenuOwner==foreground && (g.flags&GUI_INMENUMODE)) {
                for (i=0;i<GetMenuItemCount(menu);++i) {
                    if (GetMenuItemID(menu,i)==2 && GetMenuItemRect(NULL,menu,(UINT)i,&rect)) {
                        wsprintfA(line,"QUOOL_NOTEPAD_OPEN_COMMAND x=%d y=%d\r\n",
                            (rect.left+rect.right)/2,(rect.top+rect.bottom)/2);
                        emit(line);
                    }
                }
            }
            last_menu=GetTickCount();
        }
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
        if (!requests && GetTickCount() - last_listener >= 4000) {
            HANDLE ready = OpenEventW(SYNCHRONIZE, FALSE, L"XP25.QuoolAI.TestListener");
            if (ready) {
                if (WaitForSingleObject(ready, 0) == WAIT_OBJECT_0)
                    emit("QUOOL_MOCK_READY\r\n");
                CloseHandle(ready);
            }
            last_listener = GetTickCount();
        }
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

static BOOL password_fixture, registered_fixture, list_fixture;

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
            SetTimer(window,51,250,NULL);
        } else SetWindowContextHelpId(GetDlgItem(window, 41), 7001);
        if (list_fixture) {
            item=CreateWindowW(L"ListBox",NULL,WS_CHILD|WS_VISIBLE|LBS_NOTIFY|WS_BORDER,
                175,30,130,80,window,(HMENU)43,GetModuleHandleW(NULL),NULL);
            if (!item) return -1;
            SendMessageW(item,LB_ADDSTRING,0,(LPARAM)L"Fixture item one");
            SendMessageW(item,LB_ADDSTRING,0,(LPARAM)L"Fixture item two");
        }
        return 0;
    case WM_TIMER:
        if (wparam==51 && registered_fixture && GetForegroundWindow()==window &&
            QuoolAI_RequestHelp(window,GetDlgItem(window,41))) {
            KillTimer(window,51);
            emit("QUOOL_REGISTERED_CONTROL_SENT\r\n");
        }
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
        if (LOWORD(wparam)==43 && HIWORD(wparam)==LBN_SELCHANGE) emit("QUOOL_LIST_ACTIVATED\r\n");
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
    if (!lstrcmpW(args,L"--compare-broker")) {
        extern int quool_compare_broker(void);
        return quool_compare_broker();
    }
    if (!lstrcmpW(args, L"--off-desktop")) return off_desktop();
    if (!lstrcmpW(args, L"--watch") || !lstrcmpW(args,L"--watch-lock") || !lstrcmpW(args,L"--watch-controls")) {
        watch(!lstrcmpW(args,L"--watch-lock"),!lstrcmpW(args,L"--watch-controls"));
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
    list_fixture = !lstrcmpW(args,L"--list-items");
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
    if (list_fixture) {
        HWND list=GetDlgItem(window,43);
        RECT r;
        char line[128];
        if (SendMessageW(list,LB_GETITEMRECT,1,(LPARAM)&r)!=LB_ERR) {
            MapWindowPoints(list,HWND_DESKTOP,(POINT *)&r,2);
            wsprintfA(line,"QUOOL_LIST_SECOND x=%d y=%d\r\n",(r.left+r.right)/2,(r.top+r.bottom)/2);
            emit(line);
        }
    }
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
