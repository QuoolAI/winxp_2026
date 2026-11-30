/* Caption affordances live on the interactive desktop in QuoolAI's process.
   A companion is inserted immediately above its frame in the normal Z order. */
#include "quoolai.h"
#include <uxtheme.h>
#include <vssym32.h>

#define CAP_CLASS L"XP25.QuoolAI.Caption"
#define MAX_FRAMES 64

typedef struct {
    HWND root, button;
    DWORD pid, tid;
    RECT bounds, root_rect;
    LONG style, ex;
    DWORD checked;
    BOOL visited, active, down, hot;
} Frame;

static Frame frames[MAX_FRAMES];
static HWND broker;
static HINSTANCE module;
static HWINEVENTHOOK desktop_events, object_events;
static BOOL refresh_pending, moving;
static UINT start_message, explain_message;
#define TIMER_FRAME_ORDER 13
static HHOOK f1_hook;
static HWND f1_root;
static BOOL f1_down;

static LRESULT CALLBACK stock_key(int code, WPARAM msg, LPARAM data)
{
    const KBDLLHOOKSTRUCT *key = (const KBDLLHOOKSTRUCT *)data;
    GUITHREADINFO info;
    HWND root = GetForegroundWindow();
    if (code == HC_ACTION && key->vkCode == VK_F1) {
        if (f1_down && (msg == WM_KEYUP || msg == WM_SYSKEYUP)) {
            f1_down = FALSE;
            return 1;
        }
        if (msg == WM_KEYDOWN && root && root == f1_root &&
            !(GetAsyncKeyState(VK_CONTROL) & 0x8000) && !(GetAsyncKeyState(VK_SHIFT) & 0x8000) &&
            !(GetAsyncKeyState(VK_MENU) & 0x8000) && !(GetAsyncKeyState(VK_LWIN) & 0x8000) &&
            !(GetAsyncKeyState(VK_RWIN) & 0x8000)) {
            info.cbSize = sizeof info;
            if (GetGUIThreadInfo(GetWindowThreadProcessId(root, NULL), &info) && !(info.flags & (GUI_INMOVESIZE | GUI_INMENUMODE | GUI_POPUPMENUMODE | GUI_SYSTEMMENUMODE)) &&
                info.hwndActive == root) {
                if (!f1_down && !PostMessageW(broker, explain_message, (WPARAM)root,
                        (LPARAM)(info.hwndFocus ? info.hwndFocus : root)))
                    return CallNextHookEx(f1_hook, code, msg, data);
                f1_down = TRUE;
                return 1;
            }
        }
    }
    return CallNextHookEx(f1_hook, code, msg, data);
}


static BOOL hit_at(HWND root, int x, int y, int *hit)
{
    DWORD_PTR value;
    if (!SendMessageTimeoutW(root, WM_NCHITTEST, 0, MAKELPARAM(x, y),
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 15, &value)) return FALSE;
    *hit = (int)value;
    return TRUE;
}

static BOOL layout(HWND root, RECT *button)
{
    TITLEBARINFO bar;
    LONG style = GetWindowLongW(root, GWL_STYLE);
    LONG ex = GetWindowLongW(root, GWL_EXSTYLE);
    int x, y, hit, width, last, wanted, limit, right = 0;
    POINT client = {0,0};
    DWORD start = GetTickCount();
    if ((style & (WS_CAPTION | WS_SYSMENU)) != (WS_CAPTION | WS_SYSMENU) ||
        (ex & (WS_EX_TOOLWINDOW | WS_EX_LAYOUTRTL | WS_EX_TOPMOST)) ||
        !IsWindowVisible(root) || !IsWindowEnabled(root) || IsIconic(root)) return FALSE;
    bar.cbSize = sizeof bar;
    if (!GetTitleBarInfo(root, &bar) || IsRectEmpty(&bar.rcTitleBar)) return FALSE;
    width = bar.rcTitleBar.bottom - bar.rcTitleBar.top - 4;
    if (width < 10 || width > 64) return FALSE;
    wanted = style & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX) ? HTMINBUTTON :
             ex & WS_EX_CONTEXTHELP ? HTHELP : HTCLOSE;
    y = (bar.rcTitleBar.top + bar.rcTitleBar.bottom) / 2;
    if (!ClientToScreen(root, &client) || y >= client.y) return FALSE;
    limit = max(bar.rcTitleBar.left + width, bar.rcTitleBar.right - 7 * width);
    for (x = bar.rcTitleBar.right - 2; x >= limit; x -= 3) {
        if (GetTickCount() - start > 150 || !hit_at(root, x, y, &hit)) return FALSE;
        if (hit == wanted) {
            if (!right) right = x;
        } else if (right) break;
    }
    if (!right || x < limit) return FALSE;
    last = x + 3;
    while (last > x + 1) {
        if (!hit_at(root, last - 1, y, &hit)) return FALSE;
        if (hit != wanted) break;
        --last;
    }
    if (wanted == HTHELP) {
        while (right + 1 < bar.rcTitleBar.right) {
            if (!hit_at(root, right + 1, y, &hit)) return FALSE;
            if (hit != HTHELP) break;
            ++right;
        }
        SetRect(button, last, y - width/2, right + 1, y - width/2 + width);
    } else {
        /* Check both edges. A private frame with a different layout is skipped. */
        right = last - 1;
        if (!hit_at(root, right - 1, y, &hit) || hit != HTCAPTION ||
            !hit_at(root, right - width, y, &hit) || hit != HTCAPTION) return FALSE;
        SetRect(button, right - width, y - width/2, right, y - width/2 + width);
    }
    return button->left > bar.rcTitleBar.left + width;
}

static void queue_refresh(void)
{
    if (!refresh_pending) refresh_pending = PostMessageW(broker, QUA_CAPTION_REFRESH, 0, 0);
}

static BOOL exposed(HWND root, const RECT *bounds);

static LRESULT CALLBACK caption_proc(HWND button, UINT msg, WPARAM wp, LPARAM lp)
{
    Frame *f = (Frame *)GetWindowLongPtrW(button, GWLP_USERDATA);
    TRACKMOUSEEVENT tracking;
    PAINTSTRUCT ps;
    RECT r, actual;
    int frame_hit;
    HTHEME theme;
    POINT pt;
    if (msg == WM_NCCREATE) {
        f = (Frame *)((CREATESTRUCTW *)lp)->lpCreateParams;
        SetWindowLongPtrW(button, GWLP_USERDATA, (LONG_PTR)f);
    }
    if (!f) return DefWindowProcW(button, msg, wp, lp);
    switch (msg) {
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_MOUSEMOVE:
        if (!f->hot) {
            f->hot = TRUE;
            tracking.cbSize = sizeof tracking;
            tracking.dwFlags = TME_LEAVE;
            tracking.hwndTrack = button;
            tracking.dwHoverTime = 0;
            TrackMouseEvent(&tracking);
            InvalidateRect(button, NULL, FALSE);
        }
        return 0;
    case WM_MOUSELEAVE: f->hot = FALSE; InvalidateRect(button, NULL, FALSE); return 0;
    case WM_LBUTTONDOWN:
        f->down = TRUE;
        SetCapture(button);
        InvalidateRect(button, NULL, FALSE);
        return 0;
    case WM_CAPTURECHANGED: f->down = FALSE; InvalidateRect(button, NULL, FALSE); return 0;
    case WM_LBUTTONUP:
        if (!f->down) return 0;
        ReleaseCapture();
        pt.x = (short)LOWORD(lp); pt.y = (short)HIWORD(lp);
        ClientToScreen(button, &pt);
        if (WindowFromPoint(pt) == button && GetWindowRect(f->root,&actual) &&
            EqualRect(&actual,&f->root_rect) && PtInRect(&f->bounds,pt) &&
            hit_at(f->root,pt.x,pt.y,&frame_hit) && (frame_hit==HTHELP || frame_hit==HTCAPTION) &&
            exposed(f->root,&f->bounds) && qua_target_allowed(f->root)) {
            if (GetForegroundWindow() != f->root) SetForegroundWindow(f->root);
            PostMessageW(broker, start_message, (WPARAM)f->root, 0);
        }
        return 0;
    case WM_THEMECHANGED: f->checked=0; queue_refresh(); InvalidateRect(button, NULL, FALSE); return 0;
    case WM_PAINT:
        BeginPaint(button, &ps);
        GetClientRect(button, &r);
        theme = OpenThemeData(button, L"WINDOW");
        FillRect(ps.hdc, &r, GetSysColorBrush(f->active ? COLOR_ACTIVECAPTION : COLOR_INACTIVECAPTION));
        if (!theme || FAILED(DrawThemeBackground(theme, ps.hdc, WP_HELPBUTTON,
                (f->active ? 0 : 4) + (f->down ? HBS_PUSHED : f->hot ? HBS_HOT : HBS_NORMAL), &r, NULL)))
            DrawFrameControl(ps.hdc, &r, DFC_CAPTION, DFCS_CAPTIONHELP | (f->down ? DFCS_PUSHED : 0));
        if (theme) CloseThemeData(theme);
        EndPaint(button, &ps);
        return 0;
    }
    return DefWindowProcW(button, msg, wp, lp);
}

/* USER can move a newly activated application above normal unowned popups.
   Promote only its visible caption, and yield to any real overlapping window. */
static BOOL exposed(HWND root, const RECT *bounds)
{
    HWND other;
    RECT rect, intersection;
    WCHAR cls[64];
    for (other = GetTopWindow(NULL); other && other != root; other = GetWindow(other, GW_HWNDNEXT)) {
        if (!IsWindowVisible(other) || IsIconic(other) || !GetWindowRect(other,&rect) ||
            !IntersectRect(&intersection,&rect,bounds)) continue;
        GetClassNameW(other,cls,ARRAYSIZE(cls));
        if (lstrcmpW(cls,CAP_CLASS) && lstrcmpW(cls,L"XP25.QuoolAI.Outline")) return FALSE;
    }
    return other == root;
}

static BOOL CALLBACK sync_frame(HWND root, LPARAM unused)
{
    unsigned i;
    DWORD pid, tid;
    Frame *f = NULL;
    HWND previous;
    RECT bounds, root_rect;
    LONG style, ex;
    DWORD now=GetTickCount();
    BOOL active, changed;
    (void)unused;
    tid = GetWindowThreadProcessId(root, &pid);
    if (!tid || pid==GetCurrentProcessId() || !IsWindowVisible(root) || IsIconic(root) ||
        !IsWindowEnabled(root) || !GetWindowRect(root,&root_rect)) return TRUE;
    style=GetWindowLongW(root,GWL_STYLE);
    ex=GetWindowLongW(root,GWL_EXSTYLE);
    if ((style&(WS_CAPTION|WS_SYSMENU))!=(WS_CAPTION|WS_SYSMENU) ||
        (ex&(WS_EX_TOOLWINDOW|WS_EX_LAYOUTRTL|WS_EX_TOPMOST))) return TRUE;
    for (i = 0; i < MAX_FRAMES; i++) {
        if (frames[i].root == root && frames[i].pid == pid && frames[i].tid == tid) { f = &frames[i]; break; }
        if (!frames[i].button && !f) f = &frames[i];
    }
    if (!f) return TRUE;
    if (f->button && f->checked && now-f->checked<8000 && style==f->style && ex==f->ex &&
        EqualRect(&root_rect,&f->root_rect)) bounds=f->bounds;
    else {
        if (!layout(root,&bounds)) return TRUE;
        f->checked=now;
    }
    if (!exposed(root,&bounds) || !qua_target_allowed(root)) return TRUE;
    f->root_rect=root_rect;
    f->style=style;
    f->ex=ex;
    if (!f->button) {
        f->root = root; f->pid = pid; f->tid = tid;
        f->button = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, CAP_CLASS,
            L"QuoolAI context help", WS_POPUP, 0, 0, 0, 0, NULL, NULL, module, f);
        if (!f->button) { ZeroMemory(f, sizeof *f); return TRUE; }
        SetPropW(f->button,L"XP25.QuoolAI.Frame",root);
    }
    active = root == GetForegroundWindow();
    changed = !EqualRect(&bounds, &f->bounds);
    f->visited = TRUE;
    f->bounds = bounds;
    previous = GetWindow(root, GW_HWNDPREV);
    if (!active && (GetWindowLongW(f->button,GWL_EXSTYLE) & WS_EX_TOPMOST))
        SetWindowPos(f->button,HWND_NOTOPMOST,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOACTIVATE);
    if ((active && !(GetWindowLongW(f->button,GWL_EXSTYLE) & WS_EX_TOPMOST)) ||
        (!active && previous != f->button) || changed || !IsWindowVisible(f->button)) {
        if (previous == f->button) previous = GetWindow(f->button, GW_HWNDPREV);
        SetWindowPos(f->button, active ? HWND_TOPMOST : previous && !(GetWindowLongW(previous, GWL_EXSTYLE) & WS_EX_TOPMOST)
                     ? previous : HWND_TOP, bounds.left, bounds.top,
                     bounds.right - bounds.left, bounds.bottom - bounds.top,
                     SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOOWNERZORDER);
    }
    if (active != f->active) { f->active = active; InvalidateRect(f->button, NULL, FALSE); }
    return TRUE;
}

void qua_caption_refresh(void)
{
    unsigned i;
    refresh_pending = FALSE;
    for (i = 0; i < MAX_FRAMES; ++i) frames[i].visited = FALSE;
    f1_root = NULL;
    if (!moving && qua_default_desktop()) {
        HWND active = GetForegroundWindow();
        EnumWindows(sync_frame, 0);
        if (qua_stock_f1(active) && qua_target_allowed(active)) f1_root = active;
    }
    if (f1_root && !f1_hook)
        f1_hook = SetWindowsHookExW(WH_KEYBOARD_LL, stock_key, module, 0);
    if (!f1_root && f1_hook) {
        UnhookWindowsHookEx(f1_hook);
        f1_hook = NULL; f1_down = FALSE;
    }
    for (i = 0; i < MAX_FRAMES; ++i) {
        if (frames[i].button && !frames[i].visited) {
            DestroyWindow(frames[i].button);
            ZeroMemory(&frames[i], sizeof frames[i]);
        }
    }
}

BOOL qua_caption_at(HWND root, POINT pt)
{
    unsigned i;
    HWND hit = WindowFromPoint(pt);
    for (i = 0; i < MAX_FRAMES; ++i)
        if (frames[i].root == root && frames[i].button == hit && hit) return TRUE;
    return FALSE;
}

static void CALLBACK changed(HWINEVENTHOOK hook, DWORD event, HWND hwnd, LONG object,
                             LONG child, DWORD thread, DWORD stamp)
{
    (void)hook; (void)thread; (void)stamp;
    if (event < EVENT_OBJECT_CREATE && event != EVENT_SYSTEM_FOREGROUND &&
        event != EVENT_SYSTEM_MOVESIZESTART && event != EVENT_SYSTEM_MOVESIZEEND &&
        event != EVENT_SYSTEM_MINIMIZESTART && event != EVENT_SYSTEM_MINIMIZEEND) return;
    if (event == EVENT_SYSTEM_MOVESIZESTART) moving = TRUE;
    if (event == EVENT_SYSTEM_MOVESIZEEND || event == EVENT_SYSTEM_FOREGROUND) moving = FALSE;
    if (event >= EVENT_OBJECT_CREATE &&
        (object != OBJID_WINDOW || child != CHILDID_SELF ||
         (hwnd && GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD))) return;
    queue_refresh();
}

static void CALLBACK check_order(HWND window, UINT message, UINT_PTR id, DWORD now)
{
    unsigned i;
    static DWORD checked;
    (void)window; (void)message; (void)id;
    if (now - checked > 2200) {
        checked = now;
        queue_refresh();
        return;
    }
    for (i = 0; i < MAX_FRAMES; ++i)
        if (frames[i].button && !frames[i].active && GetWindow(frames[i].root, GW_HWNDPREV) != frames[i].button) {
            queue_refresh();
            break;
        }
}

void qua_caption_init(HWND host, HINSTANCE inst, UINT start, UINT explain)
{
    WNDCLASSW wc;
    broker = host; module = inst; start_message = start; explain_message = explain;
    ZeroMemory(&wc, sizeof wc);
    wc.hInstance = inst;
    wc.lpfnWndProc = caption_proc;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = CAP_CLASS;
    if (!RegisterClassW(&wc)) return;
    desktop_events = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND, NULL,
        changed, 0, 0, WINEVENT_OUTOFCONTEXT);
    object_events = SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_LOCATIONCHANGE, NULL,
        changed, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    if (desktop_events && object_events) {
        SetTimer(broker, TIMER_FRAME_ORDER, 400, check_order);
        queue_refresh();
    }
}

void qua_caption_close(void)
{
    KillTimer(broker, TIMER_FRAME_ORDER);
    if (desktop_events) UnhookWinEvent(desktop_events);
    if (object_events) UnhookWinEvent(object_events);
    moving = TRUE;
    qua_caption_refresh();
}
