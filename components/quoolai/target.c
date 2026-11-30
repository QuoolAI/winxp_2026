#include "quoolai.h"
#include <commctrl.h>
#include <limits.h>
#include <psapi.h>
#include <string.h>
#include <winver.h>

static BOOL object_named(HANDLE object, const WCHAR *expected)
{
    WCHAR name[64];
    DWORD needed;
    return object && GetUserObjectInformationW(object, UOI_NAME, name, sizeof name, &needed) &&
        !lstrcmpiW(name, expected);
}

BOOL qua_default_desktop(void)
{
    HDESK input;
    BOOL allowed;
    if (!object_named(GetProcessWindowStation(), L"WinSta0") ||
        !object_named(GetThreadDesktop(GetCurrentThreadId()), L"Default"))
        return FALSE;
    input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!input) return FALSE;
    allowed = object_named(input, L"Default");
    CloseDesktop(input);
    return allowed;
}

static BOOL image_name(HWND window, char *app, DWORD capacity, char *image, DWORD image_capacity)
{
    DWORD pid;
    HANDLE process;
    DWORD size;
    const char *name;
    if (!GetWindowThreadProcessId(window, &pid) || pid == GetCurrentProcessId()) return FALSE;
    process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process) return FALSE;
    size = GetProcessImageFileNameA(process, image, image_capacity);
    CloseHandle(process);
    if (!size || size >= image_capacity - 1) return FALSE;
    image[size] = 0;
    name = strrchr(image, '\\');
    if (!name || strlen(name + 1) >= capacity) return FALSE;
    lstrcpynA(app, name + 1, capacity);
    CharLowerBuffA(app, lstrlenA(app));
    return TRUE;
}

static BOOL CALLBACK credential_edit(HWND item, LPARAM found)
{
    char class_name[32];
    if (IsWindowVisible(item) && GetClassNameA(item, class_name, sizeof class_name) &&
        !lstrcmpiA(class_name, "Edit") && (GetWindowLongW(item, GWL_STYLE) & ES_PASSWORD)) {
        *(BOOL *)found = TRUE;
        return FALSE;
    }
    return TRUE;
}

BOOL qua_target_allowed(HWND window)
{
    static const char *const blocked[] = {
        "winlogon.exe", "lsass.exe", "logonui.exe", "logon.scr", "csrss.exe",
        "services.exe", "runas.exe", "credwiz.exe", "tscon.exe", "mstsc.exe", "consent.exe"
    };
    RECT rect, client;
    MONITORINFO monitor;
    BOOL credentials = FALSE;
    char app[80], image[1024];
    unsigned i;
    if (!window || !qua_default_desktop() || !IsWindowVisible(window) || !IsWindowEnabled(window) ||
        IsIconic(window) || !GetWindowRect(window, &rect) ||
        (GetWindowLongW(window, GWL_STYLE) & WS_CHILD) ||
        !image_name(window, app, sizeof app, image, sizeof image))
        return FALSE;
    for (i = 0; i < sizeof blocked / sizeof *blocked; ++i)
        if (!strcmp(app, blocked[i])) return FALSE;
    monitor.cbSize = sizeof monitor;
    if (!GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &monitor)) return FALSE;
    if (GetClientRect(window, &client)) {
        MapWindowPoints(window, HWND_DESKTOP, (POINT *)&client, 2);
        if (client.left <= monitor.rcMonitor.left && client.top <= monitor.rcMonitor.top &&
            client.right >= monitor.rcMonitor.right && client.bottom >= monitor.rcMonitor.bottom)
            return FALSE;
    }
    EnumChildWindows(window, credential_edit, (LPARAM)&credentials);
    return !credentials;
}

typedef struct {
    HWND root, item;
    POINT point;
    RECT rect;
    unsigned long area;
} Pick;

static BOOL CALLBACK pick_child(HWND child, LPARAM data)
{
    Pick *pick = (Pick *)data;
    RECT rect, parent_rect;
    HWND parent;
    char name[32];
    unsigned long area;
    if (!IsWindowVisible(child) || !GetWindowRect(child, &rect) || !PtInRect(&rect, pick->point))
        return TRUE;
    if (GetClassNameA(child, name, sizeof name) && !lstrcmpiA(name, "Button") &&
        (GetWindowLongW(child, GWL_STYLE) & 15) == BS_GROUPBOX) return TRUE;
    for (parent = GetParent(child); parent && parent != pick->root; parent = GetParent(parent)) {
        if (!GetClientRect(parent, &parent_rect)) return TRUE;
        MapWindowPoints(parent, HWND_DESKTOP, (POINT *)&parent_rect, 2);
        if (!PtInRect(&parent_rect, pick->point)) return TRUE;
    }
    if (parent != pick->root) return TRUE;
    area = (unsigned long)(rect.right - rect.left) * (rect.bottom - rect.top);
    if (area < pick->area) {
        pick->area = area;
        pick->item = child;
        pick->rect = rect;
    }
    return TRUE;
}

HWND qua_pick(HWND root, POINT point, RECT *rect)
{
    HWND hit;
    Pick pick;
    if (!root || GetForegroundWindow() != root) return NULL;
    hit = WindowFromPoint(point);
    if (!hit || GetAncestor(hit, GA_ROOT) != root || !GetWindowRect(root, &pick.rect))
        return NULL;
    pick.root = root;
    pick.item = root;
    pick.point = point;
    pick.area = ULONG_MAX;
    EnumChildWindows(root, pick_child, (LPARAM)&pick);
    *rect = pick.rect;
    return pick.item;
}

static QuaRole control_role(HWND window, const char *name)
{
    LONG style;
    if (!lstrcmpiA(name, "Button")) {
        style = GetWindowLongW(window, GWL_STYLE) & 15;
        if (style == BS_RADIOBUTTON || style == BS_AUTORADIOBUTTON) return Q_RADIO;
        if (style == BS_CHECKBOX || style == BS_AUTOCHECKBOX ||
            style == BS_3STATE || style == BS_AUTO3STATE) return Q_CHECK;
        return style == BS_GROUPBOX ? Q_LABEL : Q_BUTTON;
    }
    if (!lstrcmpiA(name, "Edit") || !lstrcmpiA(name, "RichEdit20W")) return Q_EDIT;
    if (!lstrcmpiA(name, "ComboBox") || !lstrcmpiA(name, "ComboBoxEx32")) return Q_COMBO;
    if (!lstrcmpiA(name, "ListBox") || !lstrcmpiA(name, "SysListView32")) return Q_LIST;
    if (!lstrcmpiA(name, "SysTreeView32")) return Q_TREE;
    if (!lstrcmpiA(name, "SysTabControl32")) return Q_TAB;
    if (!lstrcmpiA(name, "msctls_trackbar32")) return Q_SLIDER;
    if (!lstrcmpiA(name, "ToolbarWindow32")) return Q_TOOLBAR;
    if (!lstrcmpiA(name, "msctls_statusbar32")) return Q_STATUS;
    if (!lstrcmpiA(name, "Static")) return Q_LABEL;
    if (!strcmp(name, "#32768")) return Q_MENU;
    if (!strcmp(name, "#32770")) return Q_WINDOW;
    return Q_UNKNOWN;
}

/* Only read version resources from a file under the installed Windows tree. */
static char *windows_image(char *image)
{
    char win[MAX_PATH], drive[3], device[192];
    unsigned n = GetWindowsDirectoryA(win, sizeof win);
    size_t length;
    if (n < 3 || n >= sizeof win || win[1] != ':') return NULL;
    drive[0] = win[0]; drive[1] = ':'; drive[2] = 0;
    if (!QueryDosDeviceA(drive, device, sizeof device)) return NULL;
    length = strlen(device);
    if (_strnicmp(image, device, length) || _strnicmp(image + length, win + 2, n - 2) ||
        image[length + n - 2] != '\\') return NULL;
    image[length - 2] = drive[0];
    image[length - 1] = ':';
    return image + length - 2;
}

static QuaTopic dialog_topic(HWND window, const char *app);

BOOL qua_stock_f1(HWND root)
{
    static const char *const names[] = {"notepad.exe", "calc.exe", "mspaint.exe", "explorer.exe",
        "control.exe", "rundll32.exe", "mmc.exe"};
    char app[80], image[1024];
    unsigned i;
    if (!image_name(root, app, sizeof app, image, sizeof image) || !windows_image(image)) return FALSE;
    for (i = 0; i < ARRAYSIZE(names); ++i) if (!strcmp(app, names[i])) {
        char cls[48];
        if (!GetClassNameA(root, cls, sizeof cls)) return FALSE;
        if (!strcmp(app,"rundll32.exe") || !strcmp(app,"control.exe"))
            return dialog_topic(root, app) != Q_GENERAL;
        if (!strcmp(app,"explorer.exe"))
            return !strcmp(cls,"ExploreWClass") || !strcmp(cls,"CabinetWClass");
        return !strcmp(cls,"Notepad") || !strcmp(cls,"SciCalc") || !strcmp(cls,"MSPaintApp") ||
               !strcmp(cls,"MMCMainFrame");
    }
    return FALSE;
}

static void read_version(char *path, QuaContext *context)
{
    DWORD ignored, bytes = GetFileVersionInfoSizeA(path, &ignored);
    VS_FIXEDFILEINFO *fixed;
    UINT length;
    void *block;
    if (!bytes || bytes > 256 * 1024) return;
    block = HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!block) return;
    if (GetFileVersionInfoA(path, 0, bytes, block) &&
        VerQueryValueA(block, "\\", (void **)&fixed, &length) &&
        length >= sizeof *fixed && fixed->dwSignature == 0xfeef04bd) {
        context->version_ms = fixed->dwFileVersionMS;
        context->version_ls = fixed->dwFileVersionLS;
    }
    HeapFree(GetProcessHeap(), 0, block);
}

static QuaTopic dialog_topic(HWND window, const char *app)
{
    static const struct { const char *app; const WCHAR *title; QuaTopic topic; } dialogs[] = {
        {"rundll32.exe", L"Display Properties", Q_DISPLAY},
        {"control.exe", L"Display Properties", Q_DISPLAY},
        {"rundll32.exe", L"System Properties", Q_SYSTEM},
        {"control.exe", L"System Properties", Q_SYSTEM},
        {"rundll32.exe", L"Windows Firewall", Q_FIREWALL},
        {"control.exe", L"Windows Firewall", Q_FIREWALL},
        {"rundll32.exe", L"Power Options Properties", Q_POWER},
        {"control.exe", L"Power Options Properties", Q_POWER},
        {"explorer.exe", L"Folder Options", Q_FOLDERS},
        {"rundll32.exe", L"Folder Options", Q_FOLDERS},
        {"explorer.exe", L"Taskbar and Start Menu Properties", Q_TASKBAR},
        {"mmc.exe", L"Services", Q_SERVICES},
        {"mmc.exe", L"Device Manager", Q_DEVICES}
    };
    WCHAR title[96];
    unsigned i;
    if (strcmp(app, "explorer.exe") && strcmp(app, "mmc.exe") &&
        strcmp(app, "control.exe") && strcmp(app, "rundll32.exe")) return Q_GENERAL;
    /* Top-level caption is process-independent; never query a control's text or value. */
    if (!GetWindowTextW(window, title, sizeof title)) return Q_GENERAL;
    for (i = 0; i < sizeof dialogs / sizeof *dialogs; ++i)
        if (!strcmp(app, dialogs[i].app) && !lstrcmpiW(title, dialogs[i].title))
            return dialogs[i].topic;
    return Q_GENERAL;
}

BOOL qua_context(HWND root, HWND item, POINT point, QuaContext *context)
{
    OSVERSIONINFOW os;
    DWORD_PTR hit;
    char image[1024], *path;
    ZeroMemory(context, sizeof *context);
    if (!item || !qua_target_allowed(root) || GetForegroundWindow() != root ||
        GetAncestor(item, GA_ROOT) != root ||
        !image_name(root, context->app, sizeof context->app, image, sizeof image) ||
        !GetClassNameA(root, context->window_class, sizeof context->window_class) ||
        !GetClassNameA(item, context->control_class, sizeof context->control_class))
        return FALSE;
    context->role = control_role(item, context->control_class);
    if (root == item) {
        if (context->role == Q_UNKNOWN) context->role = Q_WINDOW;
        if (SendMessageTimeoutW(root, WM_NCHITTEST, 0, MAKELPARAM(point.x, point.y),
                                SMTO_ABORTIFHUNG | SMTO_BLOCK, 40, &hit)) {
            if (hit == HTMENU || hit == HTSYSMENU) context->role = Q_MENU;
            if (hit == HTCAPTION || hit == HTHELP || hit == HTMINBUTTON ||
                hit == HTMAXBUTTON || hit == HTCLOSE) context->role = Q_CAPTION;
        }
    } else {
        context->control = (unsigned long)GetDlgCtrlID(item);
    }
    context->help_id = GetWindowContextHelpId(item);
    ZeroMemory(&os, sizeof os);
    os.dwOSVersionInfoSize = sizeof os;
    if (GetVersionExW(&os)) context->windows_build = os.dwBuildNumber;
    path = windows_image(image);
    if (!path) return TRUE;
    read_version(path, context);
    context->topic = dialog_topic(root, context->app);
    /* Disk Policies from the stock disk property-page extension. Require the
       two sibling policy radio buttons as well as the host and resource ID. */
    if ((!strcmp(context->app, "mmc.exe") || !strcmp(context->app, "rundll32.exe")) &&
        context->role == Q_CHECK && context->control == 5406 && !strcmp(context->window_class, "#32770") &&
        GetDlgItem(GetParent(item), 5401) && GetDlgItem(GetParent(item), 5403))
        context->topic = Q_DISK_CACHE;
    if (context->topic == Q_DISPLAY)
        context->topic = qua_display_topic((int)context->control, context->role);
    if (context->topic == Q_GENERAL && !strcmp(context->app, "explorer.exe")) {
        if (!strcmp(context->window_class, "CabinetWClass") || !strcmp(context->window_class, "ExploreWClass"))
            context->topic = Q_EXPLORER;
        if (!strcmp(context->window_class, "Shell_TrayWnd")) context->topic = Q_TASKBAR;
    }
    return TRUE;
}

BOOL qua_app_description(HWND root, DWORD help, QuoolAI_Description *doc)
{
    WCHAR image[1024], dev[MAX_PATH], path[MAX_PATH], drive[] = L"C:\\", key[192];
    HANDLE proc;
    HKEY k;
    DWORD pid, n, bytes=sizeof *doc, type, drives=GetLogicalDrives();
    unsigned i,len;
    BOOL ok;
    if (!help || !GetWindowThreadProcessId(root,&pid)) return FALSE;
    proc=OpenProcess(PROCESS_QUERY_INFORMATION,FALSE,pid);
    if (!proc) return FALSE;
    n=GetProcessImageFileNameW(proc,image,ARRAYSIZE(image)); CloseHandle(proc);
    if (!n || n>=ARRAYSIZE(image)) return FALSE;
    for (i=0; i<26; ++i) {
        drive[0]=(WCHAR)(L'A'+i); drive[2]=L'\\';
        if (!(drives&(1UL<<i)) || GetDriveTypeW(drive)!=DRIVE_FIXED) continue;
        drive[2]=0;
        if (!QueryDosDeviceW(drive,dev,MAX_PATH)) continue;
        len=lstrlenW(dev);
        if (n<=len || _wcsnicmp(dev,image,len) || image[len]!=L'\\' || n-len+3>MAX_PATH) continue;
        lstrcpyW(path,drive); lstrcatW(path,image+len);
        if (!QuoolAI_TopicKey(path,help,key) || RegOpenKeyExW(HKEY_CURRENT_USER,key,0,KEY_QUERY_VALUE,&k)) return FALSE;
        ok=!RegQueryValueExW(k,L"Article",NULL,&type,(BYTE *)doc,&bytes) && type==REG_BINARY &&
            bytes==sizeof *doc && !doc->title[95] && !doc->description[599] && !doc->troubleshooting[399] &&
            doc->title[0] && doc->description[0];
        RegCloseKey(k);
        return ok;
    }
    return FALSE;
}
