#include "quoolai.h"
#include "resource.h"
#include <commctrl.h>
#include <string.h>

#define WM_QUOOL_START (WM_APP + 1)
#define WM_QUOOL_PICK (WM_APP + 2)
#define WM_QUOOL_CANCEL (WM_APP + 3)
#define WM_QUOOL_INDEX (WM_APP + 4)
#define WM_QUOOL_INSPECT (WM_APP + 5)
#define QUA_TRAY (WM_APP + 6)
#define TIMER_SELECTION 1
#define TIMER_NETWORK 2
#define TIMER_ACCESSIBILITY 3
#define ID_TRAY_HELP 300
#define ID_TRAY_EXIT 301
#define CACHE_SLOTS 16

typedef struct {
    QuaContext context;
    unsigned mode, revision;
    WCHAR endpoint[430], model[100];
    BOOL filled;
    WCHAR text[QUA_ARTICLE_MAX];
} CacheEntry;

static HANDLE access_worker;
static DWORD access_started;
static QuaContext access_context;
static RECT access_rect;
static HWND access_root, access_item;

static void stop_access(void)
{
    if (access_worker) {
        if (WaitForSingleObject(access_worker,0)==WAIT_TIMEOUT) TerminateProcess(access_worker,0);
        CloseHandle(access_worker);
        access_worker=NULL;
    }
}

static HINSTANCE instance;
static HWND broker, article, outline, target, last_target;
static HHOOK mouse_hook, key_hook;
static HCURSOR help_cursor;
static UINT select_message, explain_message;
static BOOL select_pressed, escape_pressed, hotkey_registered, caption_start;
static POINT clicked;
static DWORD select_started;
static QuaContext current;
static QuoolAI_Description app_doc;
static BOOL have_app_doc, deferred;
static QuaSettings settings;
static QuaRequest *request;
static HANDLE worker;
static unsigned view_mode, cache_slot;
static CacheEntry cache[CACHE_SLOTS];
static BOOL network_visible;
static WCHAR followup[241];
static const WCHAR cache_key[]=L"Software\\XP25\\QuoolAI\\Cache2";
static int initial_width, initial_height;
static const int layout_ids[] = {ID_TITLE, ID_SOURCE, ID_TOPICS, ID_TEXT,
    ID_SELECT, ID_DETAILS, ID_TROUBLE, ID_RELATED, ID_AI, ID_FOLLOW_BUTTON, ID_SETTINGS_BUTTON, IDCANCEL};
static RECT initial_layout[ARRAYSIZE(layout_ids)];

BOOL qua_legacy_app(const char *name)
{
    WCHAR wide[80];
    const WCHAR *first=settings.native_help, *last, *end;
    int length=MultiByteToWideChar(CP_ACP,0,name,-1,wide,ARRAYSIZE(wide));
    if (length<=1) return FALSE;
    while (*first) {
        while (*first==L' ' || *first==L',') ++first;
        end=first;
        while (*end && *end!=L',') ++end;
        last=end;
        while (last>first && last[-1]==L' ') --last;
        if (last-first==length-1 && !_wcsnicmp(first,wide,length-1)) return TRUE;
        first=end;
    }
    return FALSE;
}

static void cache_load(void)
{
    HKEY k;
    unsigned i;
    WCHAR name[16];
    DWORD type, bytes;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,cache_key,0,KEY_QUERY_VALUE,&k)) return;
    for (i=0;i<CACHE_SLOTS;++i) {
        CacheEntry *c=cache+i;
        bytes=sizeof *c;
        wsprintfW(name,L"%u",i);
        if (RegQueryValueExW(k,name,NULL,&type,(BYTE *)c,&bytes) || type!=REG_BINARY ||
            bytes!=sizeof *c || c->revision!=QUA_BUILD || c->mode>3 || !c->filled ||
            c->text[ARRAYSIZE(c->text)-1] || c->endpoint[ARRAYSIZE(c->endpoint)-1] ||
            c->model[ARRAYSIZE(c->model)-1] || c->context.app[sizeof c->context.app-1] ||
            c->context.window_class[sizeof c->context.window_class-1] ||
            c->context.control_class[sizeof c->context.control_class-1] ||
            c->context.image_revision[sizeof c->context.image_revision-1])
            ZeroMemory(c,sizeof *c);
        else cache_slot=i+1;
    }
    RegCloseKey(k);
}

static void cache_save(unsigned i)
{
    HKEY k;
    WCHAR name[16];
    CacheEntry *c=cache+i;
    if (RegCreateKeyExW(HKEY_CURRENT_USER,cache_key,0,NULL,0,KEY_SET_VALUE,NULL,&k,NULL)) return;
    wsprintfW(name,L"%u",i);
    RegSetValueExW(k,name,0,REG_BINARY,(BYTE *)c,sizeof *c);
    RegCloseKey(k);
}

static INT_PTR CALLBACK question_proc(HWND w,UINT msg,WPARAM wp,LPARAM lp)
{
    WCHAR *result=(WCHAR *)GetWindowLongPtrW(w,DWLP_USER);
    if (msg==WM_INITDIALOG) {
        SetWindowLongPtrW(w,DWLP_USER,lp);
        SendDlgItemMessageW(w,ID_QUESTION,EM_SETLIMITTEXT,240,0);
        return TRUE;
    }
    if (msg==WM_COMMAND && LOWORD(wp)==IDOK && result) {
        if (GetDlgItemTextW(w,ID_QUESTION,result,241)) EndDialog(w,IDOK);
        return TRUE;
    }
    if (msg==WM_COMMAND && LOWORD(wp)==IDCANCEL) { EndDialog(w,IDCANCEL); return TRUE; }
    return FALSE;
}

static void text_from_ascii(HWND window, int id, const char *text)
{
    WCHAR value[2100];
    if (MultiByteToWideChar(CP_ACP, 0, text, -1, value, ARRAYSIZE(value)))
        SetDlgItemTextW(window, id, value);
}

static void render_offline(const WCHAR *status)
{
    const QuaArticle *entry = qua_article(current.topic);
    char body[2000];
    const char *summary = entry->summary;
    const char *title = entry->title;
    if (have_app_doc) {
        SetDlgItemTextW(article, ID_TITLE, app_doc.title);
        SetDlgItemTextW(article, ID_TEXT, view_mode==2 && app_doc.troubleshooting[0] ?
                        app_doc.troubleshooting : app_doc.description);
        SetDlgItemTextW(article, ID_SOURCE, status ? status : L"Application-provided documentation (local)");
        return;
    }
    if (current.topic == Q_GENERAL && current.role != Q_UNKNOWN) {
        title = qua_role_name(current.role);
        summary = "QuoolAI identified the control type. Local help does not identify the exact command or setting here.";
    }
    text_from_ascii(article, ID_TITLE, title);
    if (view_mode == 0) {
        wsprintfA(body, "What is it?\r\n%s", summary);
    } else if (view_mode == 1) {
        wsprintfA(body, "What is it?\r\n%s\r\n\r\nWhat does it do? Should I change it?\r\n%s", summary, entry->details);
    } else if (view_mode == 2) {
        wsprintfA(body, "Troubleshooting\r\n%s", entry->troubleshooting);
    } else {
        wsprintfA(body, "Related settings\r\nChoose a related topic from the list above for its built-in article.");
    }
    text_from_ascii(article, ID_TEXT, body);
    SetDlgItemTextW(article, ID_SOURCE, status ? status :
        (current.topic == Q_GENERAL && current.role != Q_UNKNOWN ? L"Local control metadata" : L"Built-in reference (offline)"));
}

static void cancel_request(const WCHAR *status)
{
    if (request) InterlockedExchange(&request->cancelled, 1);
    network_visible = FALSE;
    deferred = FALSE;
    SetDlgItemTextW(article, ID_AI, L"Ask AI");
    if (status) render_offline(status);
}

static void start_request(void)
{
    unsigned i;
    if (!settings.enabled) {
        render_offline(L"AI requests are off. Enable them in Settings.");
        return;
    }
    for (i = 0; !followup[0] && i < CACHE_SLOTS; ++i) {
        if (cache[i].filled && !lstrcmpW(settings.model,cache[i].model) &&
            !lstrcmpW(settings.endpoint,cache[i].endpoint) && cache[i].mode == view_mode && qua_same_context(&current, &cache[i].context)) {
            SetDlgItemTextW(article, ID_TEXT, cache[i].text);
            SetDlgItemTextW(article, ID_SOURCE, L"Cached AI explanation. Details may be inferred.");
            return;
        }
    }
    if (worker) {
        if (request && request->cancelled) {
            deferred = TRUE;
            render_offline(L"Waiting for the previous AI request to close...");
            SetDlgItemTextW(article, ID_AI, L"Cancel request");
        }
        return;
    }
    request = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *request);
    if (!request) return;
    request->settings = settings;
    request->context = current;
    request->mode = view_mode;
    lstrcpyW(request->question,followup);
    request->started = GetTickCount();
    worker = CreateThread(NULL, 0, qua_generate, request, 0, NULL);
    if (!worker) {
        HeapFree(GetProcessHeap(), 0, request);
        request = NULL;
        render_offline(L"Unable to start AI request.");
        return;
    }
    network_visible = TRUE;
    SetDlgItemTextW(article, ID_AI, L"Cancel request");
    SetDlgItemTextW(article, ID_SOURCE, L"Generating an AI explanation...");
    SetTimer(broker, TIMER_NETWORK, 70, NULL);
}

static void poll_request(void)
{
    CacheEntry *entry;
    unsigned slot;
    if (!worker) return;
    if (WaitForSingleObject(worker, 0) == WAIT_OBJECT_0) {
        CloseHandle(worker);
        worker = NULL;
        KillTimer(broker, TIMER_NETWORK);
        if (network_visible) {
            if (request->status) {
                render_offline(request->status);
            } else {
                if (!request->question[0] && (request->context.file_identity[1] ||
                        request->context.file_identity[2] || request->context.role==Q_UNKNOWN)) {
                    slot=cache_slot++ % CACHE_SLOTS;
                    entry=cache+slot;
                    entry->revision=QUA_BUILD;
                    entry->context=request->context;
                    entry->mode=request->mode;
                    entry->filled=TRUE;
                    lstrcpyW(entry->model,request->settings.model);
                    lstrcpyW(entry->endpoint,request->settings.endpoint);
                    lstrcpyW(entry->text,request->text);
                    if (entry->context.image_revision[0]) cache_save(slot);
                }
                SetDlgItemTextW(article, ID_TEXT, request->text);
                SetDlgItemTextW(article, ID_SOURCE, L"AI explanation. Details may be inferred.");
            }
        }
        {
            BOOL restart=deferred;
            HeapFree(GetProcessHeap(),0,request);
            request=NULL;
            cancel_request(NULL);
            if (restart && IsWindowVisible(article)) start_request();
        }
    } else if (network_visible && GetTickCount() - request->started >= QUA_REQUEST_MS) {
        cancel_request(L"AI request timed out. Offline help is shown.");
    }
}

static void position_article(const RECT *anchor)
{
    MONITORINFO monitor;
    RECT rect, work;
    int x, y, width, height;
    GetWindowRect(article, &rect);
    width = rect.right - rect.left;
    height = rect.bottom - rect.top;
    monitor.cbSize = sizeof monitor;
    if (!GetMonitorInfoW(MonitorFromRect(anchor, MONITOR_DEFAULTTONEAREST), &monitor)) return;
    work = monitor.rcWork;
    if (width > work.right - work.left) width = work.right - work.left;
    if (height > work.bottom - work.top) height = work.bottom - work.top;
    x = anchor->right + 8;
    y = anchor->bottom + 8;
    if (x + width > work.right) x = anchor->left - width - 8;
    if (x < work.left) x = work.left;
    if (y + height > work.bottom) y = anchor->top - height - 8;
    if (y < work.top) y = work.top;
    SetWindowPos(article, NULL, x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE);
}

static void image_revision(char revision[128])
{
    WCHAR path[MAX_PATH];
    HANDLE file;
    DWORD n,i,size;
    revision[0]=0;
    if (!GetWindowsDirectoryW(path,MAX_PATH) || path[1]!=L':') return;
    lstrcpyW(path+2,L"\\xp25\\image-revision.txt");
    file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
                     FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if (file==INVALID_HANDLE_VALUE) return;
    size=GetFileSize(file,NULL);
    if (size && size<128 && ReadFile(file,revision,size,&n,NULL) && n==size) {
        while (n && (revision[n-1]=='\r' || revision[n-1]=='\n')) --n;
        revision[n]=0;
        for (i=0;i<n;++i) if ((unsigned char)revision[i]<32 || (unsigned char)revision[i]>126) {
            revision[0]=0;
            break;
        }
    } else revision[0]=0;
    CloseHandle(file);
}

static void show_article(const QuaContext *context, const RECT *anchor, HWND root)
{
    stop_access();
    KillTimer(broker,TIMER_ACCESSIBILITY);
    followup[0]=0;
    current = *context;
    image_revision(current.image_revision);
    have_app_doc = root && current.topic == Q_GENERAL && qua_app_description(root,current.help_id,&app_doc);
    view_mode = 0;
    cancel_request(NULL);
    SendDlgItemMessageW(article, ID_TOPICS, CB_SETCURSEL, context->topic, 0);
    render_offline(NULL);
    if (anchor) position_article(anchor);
    ShowWindow(article, SW_SHOWNORMAL);
    SetForegroundWindow(article);
    if (settings.enabled && !have_app_doc && current.topic == Q_GENERAL && current.role != Q_UNKNOWN)
        start_request();
}

static void show_index(void)
{
    QuaContext blank;
    ZeroMemory(&blank, sizeof blank);
    if (!qua_default_desktop()) return;
    show_article(&blank, NULL, NULL);
}

static void stop_select(void)
{
    if (mouse_hook) UnhookWindowsHookEx(mouse_hook);
    if (key_hook) UnhookWindowsHookEx(key_hook);
    if (target && GetCursor() == help_cursor) SetCursor(LoadCursorW(NULL, IDC_ARROW));
    mouse_hook = NULL;
    key_hook = NULL;
    RemovePropW(broker, L"XP25.QuoolAI.Selection");
    target = NULL;
    select_pressed = FALSE;
    escape_pressed = FALSE;
    KillTimer(broker, TIMER_SELECTION);
    ShowWindow(outline, SW_HIDE);
    PostMessageW(broker, QUA_CAPTION_REFRESH, 0, 0);
}

static LRESULT CALLBACK select_mouse(int code, WPARAM message, LPARAM data)
{
    const MSLLHOOKSTRUCT *event = (const MSLLHOOKSTRUCT *)data;
    if (code == HC_ACTION && target) {
        if (message == WM_LBUTTONDOWN && GetForegroundWindow() == target) {
            clicked = event->pt;
            select_pressed = TRUE;
            return 1;
        }
        if (message == WM_LBUTTONUP && select_pressed) {
            select_pressed = FALSE;
            PostMessageW(broker, WM_QUOOL_PICK, 0, MAKELPARAM(clicked.x, clicked.y));
            return 1;
        }
    }
    return CallNextHookEx(mouse_hook, code, message, data);
}

static LRESULT CALLBACK select_key(int code, WPARAM message, LPARAM data)
{
    const KBDLLHOOKSTRUCT *event = (const KBDLLHOOKSTRUCT *)data;
    if (code == HC_ACTION && target && event->vkCode == VK_ESCAPE &&
        (GetForegroundWindow() == target || escape_pressed)) {
        if (message == WM_KEYDOWN || message == WM_SYSKEYDOWN) escape_pressed = TRUE;
        if ((message == WM_KEYUP || message == WM_SYSKEYUP) && escape_pressed) {
            escape_pressed = FALSE;
            PostMessageW(broker, WM_QUOOL_CANCEL, 0, 0);
        }
        return 1;
    }
    return CallNextHookEx(key_hook, code, message, data);
}

static void start_select(HWND root, BOOL from_caption)
{
    if (target) {
        if (!select_pressed) stop_select();
        return;
    }
    if (root != GetForegroundWindow() || !qua_target_allowed(root) ||
        (GetAsyncKeyState(VK_LBUTTON) & 0x8000)) return;
    stop_access();
    KillTimer(broker,TIMER_ACCESSIBILITY);
    target = root;
    caption_start = from_caption;
    mouse_hook = SetWindowsHookExW(WH_MOUSE_LL, select_mouse, instance, 0);
    key_hook = SetWindowsHookExW(WH_KEYBOARD_LL, select_key, instance, 0);
    if (!mouse_hook || !key_hook || !SetTimer(broker, TIMER_SELECTION, 55, NULL)) {
        stop_select();
        return;
    }
    SetPropW(broker, L"XP25.QuoolAI.Selection", root);
    last_target = root;
    select_started = GetTickCount();
    SetCursor(help_cursor);
}

static void highlight(void)
{
    POINT point;
    RECT rect, old;
    HRGN outer, inner;
    int width, height;
    if (GetTickCount() - select_started >= 20000 ||
        GetForegroundWindow() != target || !qua_default_desktop()) {
        stop_select();
        return;
    }
    if (!GetCursorPos(&point) || !qua_pick(target, point, &rect)) {
        ShowWindow(outline, SW_HIDE);
        return;
    }
    SetCursor(help_cursor);
    if (IsWindowVisible(outline) && GetWindowRect(outline, &old) && EqualRect(&rect, &old)) return;
    width = rect.right - rect.left;
    height = rect.bottom - rect.top;
    if (width < 5 || height < 5) {
        ShowWindow(outline, SW_HIDE);
        return;
    }
    outer = CreateRectRgn(0, 0, width, height);
    inner = CreateRectRgn(2, 2, width - 2, height - 2);
    if (!outer || !inner || CombineRgn(outer, outer, inner, RGN_DIFF) == ERROR ||
        !SetWindowRgn(outline, outer, FALSE)) {
        if (outer) DeleteObject(outer);
        ShowWindow(outline, SW_HIDE);
    } else {
        SetWindowPos(outline, HWND_TOPMOST, rect.left, rect.top, width, height,
                     SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }
    if (inner) DeleteObject(inner);
}

static void inspect(HWND root, HWND item, POINT point)
{
    QuaContext found;
    RECT rect;
    if (!GetWindowRect(item, &rect) || !qua_context(root, item, point, &found)) return;
    last_target = root;
    stop_access();
    KillTimer(broker,TIMER_ACCESSIBILITY);
    if (found.role==Q_LIST || found.role==Q_TREE || found.role==Q_TAB || found.role==Q_TOOLBAR ||
        found.role==Q_STATUS || found.role==Q_UNKNOWN) {
        WCHAR exe[MAX_PATH], command[MAX_PATH+100];
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        UINT n=GetModuleFileNameW(NULL,exe,MAX_PATH);
        ZeroMemory(&si,sizeof si); si.cb=sizeof si;
        if (n && n<MAX_PATH) {
            wsprintfW(command,L"\"%s\" --inspect-role %lx %lx %ld %ld",exe,(DWORD)(ULONG_PTR)root,
                      (DWORD)(ULONG_PTR)item,point.x,point.y);
            if (CreateProcessW(exe,command,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)) {
                CloseHandle(pi.hThread);
                access_worker=pi.hProcess; access_root=root; access_item=item;
                access_context=found; access_rect=rect; access_started=GetTickCount();
                if (SetTimer(broker,TIMER_ACCESSIBILITY,35,NULL)) return;
                stop_access();
            }
        }
    }
    show_article(&found, &rect, root);
}

static INT_PTR CALLBACK settings_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    QuaSettings changed;
    WCHAR key[250];
    BOOL ok;
    (void)lparam;
    switch (message) {
    case WM_INITDIALOG:
        SendDlgItemMessageW(window, ID_ENDPOINT, EM_SETLIMITTEXT, ARRAYSIZE(settings.endpoint) - 1, 0);
        SendDlgItemMessageW(window, ID_MODEL, EM_SETLIMITTEXT, ARRAYSIZE(settings.model) - 1, 0);
        SendDlgItemMessageW(window, ID_KEY, EM_SETLIMITTEXT, ARRAYSIZE(key) - 1, 0);
        SendDlgItemMessageW(window, ID_ORIGINAL_HELP, EM_SETLIMITTEXT, ARRAYSIZE(settings.native_help)-1, 0);
        SetDlgItemTextW(window, ID_ORIGINAL_HELP, settings.native_help);
        SetDlgItemTextW(window, ID_ENDPOINT, settings.endpoint);
        SetDlgItemTextW(window, ID_MODEL, settings.model);
        CheckDlgButton(window, ID_ENABLE, settings.enabled ? BST_CHECKED : BST_UNCHECKED);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wparam)==ID_CLEAR_CACHE) {
            LONG result=RegDeleteKeyW(HKEY_CURRENT_USER,cache_key);
            ZeroMemory(cache,sizeof cache);
            SetDlgItemTextW(window,ID_CLEAR_CACHE,result==ERROR_SUCCESS || result==ERROR_FILE_NOT_FOUND ?
                           L"Explanations cleared" : L"Could not clear disk cache");
            return TRUE;
        }
        if (LOWORD(wparam) == IDOK) {
            ZeroMemory(&changed, sizeof changed);
            GetDlgItemTextW(window, ID_ENDPOINT, changed.endpoint, ARRAYSIZE(changed.endpoint));
            GetDlgItemTextW(window, ID_MODEL, changed.model, ARRAYSIZE(changed.model));
            GetDlgItemTextW(window, ID_KEY, key, ARRAYSIZE(key));
            GetDlgItemTextW(window,ID_ORIGINAL_HELP,changed.native_help,ARRAYSIZE(changed.native_help));
            changed.enabled = IsDlgButtonChecked(window, ID_ENABLE) == BST_CHECKED;
            ok = qua_settings_save(&changed, key, IsDlgButtonChecked(window, ID_CLEAR) == BST_CHECKED);
            SecureZeroMemory(key, sizeof key);
            if (!ok) {
                MessageBoxW(window, L"Check the model, URL, and Credential Manager. Use HTTPS when saving an API key.",
                            L"QuoolAI Settings", MB_OK | MB_ICONWARNING);
                return TRUE;
            }
            settings = changed;
            PostMessageW(broker,QUA_CAPTION_REFRESH,0,0);
            SetDlgItemTextW(window, ID_KEY, L"");
            EndDialog(window, IDOK);
            return TRUE;
        }
        if (LOWORD(wparam) == IDCANCEL) {
            SetDlgItemTextW(window, ID_KEY, L"");
            EndDialog(window, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static INT_PTR CALLBACK article_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    RECT rect;
    QuaContext blank;
    unsigned i;
    int command, dx, dy;
    switch (message) {
    case WM_INITDIALOG:
        SendMessageW(window, WM_SETICON, ICON_SMALL, (LPARAM)LoadIconW(instance, MAKEINTRESOURCEW(ID_ICON)));
        SendMessageW(window, WM_SETICON, ICON_BIG, (LPARAM)LoadIconW(instance, MAKEINTRESOURCEW(ID_ICON)));
        for (i = 0; i < Q_TOPIC_COUNT; ++i) {
            WCHAR title[100];
            MultiByteToWideChar(CP_ACP, 0, qua_article((QuaTopic)i)->title, -1, title, ARRAYSIZE(title));
            SendDlgItemMessageW(window, ID_TOPICS, CB_ADDSTRING, 0, (LPARAM)title);
        }
        GetClientRect(window, &rect);
        initial_width = rect.right;
        initial_height = rect.bottom;
        for (i = 0; i < ARRAYSIZE(layout_ids); ++i) {
            GetWindowRect(GetDlgItem(window, layout_ids[i]), &initial_layout[i]);
            MapWindowPoints(HWND_DESKTOP, window, (POINT *)&initial_layout[i], 2);
        }
        return TRUE;
    case WM_GETMINMAXINFO:
        if (initial_width) {
            MINMAXINFO *sizes = (MINMAXINFO *)lparam;
            sizes->ptMinTrackSize.x = initial_width + 2 * GetSystemMetrics(SM_CXSIZEFRAME);
            sizes->ptMinTrackSize.y = initial_height + 2 * GetSystemMetrics(SM_CYSIZEFRAME) + GetSystemMetrics(SM_CYCAPTION);
        }
        return TRUE;
    case WM_SIZE:
        if (!initial_width || wparam == SIZE_MINIMIZED) break;
        dx = LOWORD(lparam) - initial_width;
        dy = HIWORD(lparam) - initial_height;
        for (i = 0; i < ARRAYSIZE(layout_ids); ++i) {
            command = layout_ids[i];
            rect = initial_layout[i];
            if (command == ID_TITLE || command == ID_SOURCE || command == ID_TOPICS || command == ID_TEXT) {
                rect.right += dx;
                if (command == ID_TEXT) rect.bottom += dy;
            } else {
                OffsetRect(&rect, command == IDCANCEL ? dx : 0, dy);
            }
            MoveWindow(GetDlgItem(window, command), rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top, TRUE);
        }
        return TRUE;
    case WM_CLOSE:
        cancel_request(NULL);
        ShowWindow(window, SW_HIDE);
        return TRUE;
    case WM_COMMAND:
        command = LOWORD(wparam);
        if (command == IDCANCEL) {
            SendMessageW(window, WM_CLOSE, 0, 0);
        } else if (command == ID_SELECT) {
            SendMessageW(window, WM_CLOSE, 0, 0);
            if (IsWindow(last_target)) {
                SetForegroundWindow(last_target);
                start_select(last_target, FALSE);
            }
        } else if (command == ID_TOPICS && HIWORD(wparam) == CBN_SELCHANGE) {
            ZeroMemory(&blank, sizeof blank);
            blank.topic = (QuaTopic)SendDlgItemMessageW(window, ID_TOPICS, CB_GETCURSEL, 0, 0);
            show_article(&blank, NULL, NULL);
        } else if (command == ID_DETAILS || command == ID_TROUBLE || command == ID_RELATED) {
            followup[0]=0;
            view_mode = command == ID_DETAILS ? 1 : command == ID_TROUBLE ? 2 : 3;
            cancel_request(NULL);
            render_offline(NULL);
        } else if (command==ID_FOLLOW_BUTTON) {
            if (!settings.enabled) render_offline(L"Enable AI requests in Settings to send a question.");
            else {
                WCHAR question[241]={0};
                if (DialogBoxParamW(instance,MAKEINTRESOURCEW(ID_FOLLOW),window,question_proc,(LPARAM)question)==IDOK) {
                    cancel_request(NULL);
                    lstrcpyW(followup,question);
                    start_request();
                }
            }
        } else if (command == ID_AI) {
            if (network_visible || deferred) cancel_request(L"AI request cancelled. Offline help is shown.");
            else { followup[0]=0; start_request(); }
        } else if (command == ID_SETTINGS_BUTTON) {
            cancel_request(NULL);
            if (DialogBoxParamW(instance, MAKEINTRESOURCEW(ID_SETTINGS), window, settings_proc, 0) == IDOK)
                render_offline(NULL);
        } else return FALSE;
        return TRUE;
    }
    return FALSE;
}

static BOOL notify(DWORD action)
{
    NOTIFYICONDATAW icon;
    ZeroMemory(&icon, sizeof icon);
    icon.cbSize = sizeof icon;
    icon.hWnd = broker;
    icon.uID = 1;
    icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    icon.uCallbackMessage = QUA_TRAY;
    icon.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(ID_ICON));
    lstrcpyW(icon.szTip, L"QuoolAI - Ctrl+Alt+F1");
    return Shell_NotifyIconW(action, &icon);
}

static LRESULT CALLBACK broker_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    HWND root, item;
    POINT point;
    RECT rect;
    HMENU menu;
    UINT selection;
    DWORD_PTR hit;
    BOOL from_caption;
    if ((message == select_message || message == explain_message) && select_message && explain_message) {
        root = (HWND)wparam;
        item = (HWND)lparam;
        if (root != GetForegroundWindow() || !qua_target_allowed(root)) return 0;
        if (message == explain_message && (!item || GetAncestor(item, GA_ROOT) != root)) return 0;
        return PostMessageW(window, message == select_message ? WM_QUOOL_START : WM_QUOOL_INSPECT, wparam, lparam) ? 1 : 0;
    }
    switch (message) {
    case WM_HOTKEY:
        if (wparam == 1) {
            static DWORD last_hotkey;
            DWORD now = GetTickCount();
            if ((!last_hotkey || now - last_hotkey > 300) && !(GetKeyState(VK_LBUTTON) & 0x8000))
                start_select(GetForegroundWindow(), FALSE);
            last_hotkey = now;
        }
        return 0;
    case QUA_CAPTION_REFRESH:
        qua_caption_refresh();
        return 0;
    case WM_QUOOL_START:
        start_select((HWND)wparam, TRUE);
        return 0;
    case WM_QUOOL_INSPECT:
        root = (HWND)wparam;
        item = (HWND)lparam;
        if (GetWindowRect(item, &rect)) {
            point.x = (rect.left + rect.right) / 2;
            point.y = (rect.top + rect.bottom) / 2;
            stop_select();
            inspect(root, item, point);
        }
        return 0;
    case WM_QUOOL_PICK:
        root = target;
        from_caption = caption_start;
        point.x = (short)LOWORD(lparam);
        point.y = (short)HIWORD(lparam);
        stop_select();
        if (qua_caption_at(root, point)) return 0;
        item = qua_pick(root, point, &rect);
        if (item == root && from_caption &&
            SendMessageTimeoutW(root, WM_NCHITTEST, 0, lparam, SMTO_ABORTIFHUNG | SMTO_BLOCK, 40, &hit) &&
            hit == HTHELP) return 0;
        if (item) inspect(root, item, point);
        return 0;
    case WM_QUOOL_CANCEL:
        stop_select();
        return 0;
    case WM_QUOOL_INDEX:
        {
            QuaSettings latest;
            qua_settings_load(&latest);
            if (memcmp(&settings, &latest, sizeof latest)) {
                cancel_request(NULL);
                ZeroMemory(cache, sizeof cache);
                settings = latest;
            }
        }
        last_target = GetForegroundWindow();
        show_index();
        return 0;
    case WM_TIMER:
        if (wparam==TIMER_ACCESSIBILITY && access_worker) {
            DWORD code=0;
            BOOL finished=WaitForSingleObject(access_worker,0)==WAIT_OBJECT_0;
            if (finished || GetTickCount()-access_started>900) {
                if (finished && GetExitCodeProcess(access_worker,&code) && code<0x1000000 &&
                    (code&255)>Q_UNKNOWN && (code&255)<=Q_TABITEM) {
                    access_context.role=(QuaRole)(code&255);
                    access_context.subitem=code>>8;
                }
                stop_access();
                KillTimer(window,TIMER_ACCESSIBILITY);
                if (GetForegroundWindow()==access_root && GetAncestor(access_item,GA_ROOT)==access_root &&
                    qua_target_allowed(access_root)) show_article(&access_context,&access_rect,access_root);
            }
        }
        if (wparam == TIMER_SELECTION && target) highlight();
        if (wparam == TIMER_NETWORK) poll_request();
        return 0;
    case QUA_TRAY:
        if (lparam == WM_LBUTTONUP) {
            last_target = GetForegroundWindow();
            show_index();
        }
        if (lparam == WM_RBUTTONUP && qua_default_desktop()) {
            last_target = GetForegroundWindow();
            menu = CreatePopupMenu();
            if (!menu) return 0;
            AppendMenuW(menu, MF_STRING, ID_TRAY_HELP, L"Open QuoolAI");
            AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Exit");
            GetCursorPos(&point);
            SetForegroundWindow(article);
            selection = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, point.x, point.y, 0, article, NULL);
            DestroyMenu(menu);
            if (selection == ID_TRAY_HELP) show_index();
            if (selection == ID_TRAY_EXIT) DestroyWindow(window);
        }
        return 0;
    case WM_DESTROY:
        stop_access();
        qua_caption_close();
        stop_select();
        cancel_request(NULL);
        if (hotkey_registered) UnregisterHotKey(window, 1);
        notify(NIM_DELETE);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE module, HINSTANCE previous, LPWSTR args, int show)
{
    WNDCLASSW wc;
    HWND running;
    HANDLE owner;
    DWORD waited,started;
    MSG msg;
    BOOL resident = !lstrcmpW(args, L"--resident");
    BOOL result;
    (void)previous;
    (void)show;
    if (!qua_default_desktop()) return 2;
    if (!wcsncmp(args,L"--inspect-role ",15)) return qua_accessible_role(args+15);
    owner=CreateMutexW(NULL,FALSE,L"Local\\XP25.QuoolAI.Instance.1");
    if (!owner) return 3;
    started=GetTickCount();
    for (;;) {
        running=FindWindowExW(HWND_MESSAGE,NULL,QUA_CLASS,NULL);
        if (running) {
            if (!resident) PostMessageW(running,WM_QUOOL_INDEX,0,0);
            CloseHandle(owner);
            return 0;
        }
        waited=WaitForSingleObject(owner,40);
        if (waited==WAIT_OBJECT_0 || waited==WAIT_ABANDONED) break;
        if (waited!=WAIT_TIMEOUT || GetTickCount()-started>=3000) {
            CloseHandle(owner);
            return 3;
        }
    }
    instance = module;
    help_cursor = LoadCursorW(NULL, IDC_HELP);
    InitCommonControls();
    qua_settings_load(&settings);
    cache_load();
    select_message = RegisterWindowMessageW(QUA_SELECT_MESSAGE);
    explain_message = RegisterWindowMessageW(QUA_EXPLAIN_MESSAGE);
    ZeroMemory(&wc, sizeof wc);
    wc.hInstance = instance;
    wc.lpfnWndProc = broker_proc;
    wc.lpszClassName = QUA_CLASS;
    if (!RegisterClassW(&wc)) return 3;
    broker = CreateWindowW(QUA_CLASS, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, instance, NULL);
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"XP25.QuoolAI.Outline";
    wc.hbrBackground = (HBRUSH)(COLOR_HIGHLIGHT + 1);
    if (!broker || !RegisterClassW(&wc)) return 3;
    outline = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                              wc.lpszClassName, L"", WS_POPUP, 0, 0, 0, 0, NULL, NULL, instance, NULL);
    if (!outline || !SetLayeredWindowAttributes(outline, 0, 225, LWA_ALPHA)) return 4;
    article = CreateDialogParamW(instance, MAKEINTRESOURCEW(ID_ARTICLE), NULL, article_proc, 0);
    if (!article) return 4;
    hotkey_registered = RegisterHotKey(broker, 1, MOD_CONTROL | MOD_ALT, VK_F1);
    qua_caption_init(broker, instance, WM_QUOOL_START, WM_QUOOL_INSPECT);
    notify(NIM_ADD);
    if (!resident) {
        last_target = GetForegroundWindow();
        show_index();
        if (!hotkey_registered)
            SetDlgItemTextW(article, ID_SOURCE, L"Ctrl+Alt+F1 is already assigned. Use an integrated Help command.");
    }
    while ((result = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        if (msg.hwnd && (msg.hwnd == article || IsChild(article, msg.hwnd)) &&
            IsWindowVisible(article) && IsDialogMessageW(article, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ReleaseMutex(owner);
    CloseHandle(owner);
    return result == -1 ? 5 : 0;
}
