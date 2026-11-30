#include <windows.h>
#include <psapi.h>
#include <stdio.h>

/* The compatibility probe creates its own stock application instances. */
static HWND owned_frame(DWORD pid)
{
    HWND w;
    DWORD candidate;
    for (w=GetTopWindow(NULL);w;w=GetWindow(w,GW_HWNDNEXT)) {
        if (GetWindowThreadProcessId(w,&candidate) && candidate==pid && IsWindowVisible(w) &&
            !GetWindow(w,GW_OWNER) && (GetWindowLongW(w,GWL_STYLE)&WS_CAPTION)==WS_CAPTION) return w;
    }
    return NULL;
}

static HWND companion(HWND root)
{
    HWND w=NULL;
    RECT r;
    POINT p;
    while ((w=FindWindowExW(NULL,w,L"XP25.QuoolAI.Caption",NULL))!=NULL) {
        if (GetPropW(w,L"XP25.QuoolAI.Frame")!=(HANDLE)root ||
            !IsWindowVisible(w) || !GetWindowRect(w,&r)) continue;
        p.x=(r.left+r.right)/2; p.y=(r.top+r.bottom)/2;
        if (WindowFromPoint(p)==w) return w;
    }
    return NULL;
}

static BOOL wait_companion(HWND root)
{
    DWORD start=GetTickCount();
    do { if (companion(root)) return TRUE; Sleep(70); } while (GetTickCount()-start<9000);
    return FALSE;
}

static unsigned slots(HWND root)
{
    TITLEBARINFO bar;
    POINT p;
    DWORD_PTR hit;
    unsigned mask=0;
    int limit;
    bar.cbSize=sizeof bar;
    if (!GetTitleBarInfo(root,&bar)) return 0;
    p.y=(bar.rcTitleBar.top+bar.rcTitleBar.bottom)/2;
    limit=max(bar.rcTitleBar.left,bar.rcTitleBar.right-140);
    for (p.x=bar.rcTitleBar.right-2;p.x>limit;p.x-=3) {
        if (!SendMessageTimeoutW(root,WM_NCHITTEST,0,MAKELPARAM(p.x,p.y),SMTO_ABORTIFHUNG,60,&hit)) return 0;
        if (GetAncestor(WindowFromPoint(p),GA_ROOT)!=root) continue;
        if (hit==HTMINBUTTON) mask|=1;
        if (hit==HTMAXBUTTON) mask|=2;
        if (hit==HTCLOSE) mask|=4;
    }
    return mask;
}

static void line(const char *s)
{
    HANDLE h;
    DWORD n, tries;
    for (tries=0;tries<20;++tries) {
        h=CreateFileA("COM1",GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
        if (h!=INVALID_HANDLE_VALUE) {
            WriteFile(h,s,lstrlenA(s),&n,NULL); CloseHandle(h); break;
        }
        Sleep(35);
    }
}

/* Exercise standard use of each original application's own frame, including a
   maximized caption and a minimized window. Close only the process's window. */
static BOOL check_program(const WCHAR *exe,const char *name)
{
    WCHAR path[MAX_PATH];
    PROCESS_INFORMATION child;
    STARTUPINFOW si;
    HWND root=NULL;
    DWORD start, exit_code=0, pid=0;
    unsigned normal=0, maximized=0;
    BOOL button=FALSE, restored=FALSE, minimized=FALSE, ok=FALSE;
    char result[200];
    UINT length=GetSystemDirectoryW(path,MAX_PATH);
    if (!length || length+lstrlenW(exe)+2>=MAX_PATH) return FALSE;
    lstrcatW(path,L"\\"); lstrcatW(path,exe);
    ZeroMemory(&si,sizeof si); si.cb=sizeof si;
    if (!CreateProcessW(path,NULL,NULL,NULL,FALSE,0,NULL,NULL,&si,&child)) goto done;
    pid=child.dwProcessId;
    CloseHandle(child.hThread);
    WaitForInputIdle(child.hProcess,20000);
    start=GetTickCount();
    while (GetTickCount()-start<25000 && !(root=owned_frame(child.dwProcessId)) &&
           WaitForSingleObject(child.hProcess,100)==WAIT_TIMEOUT) {}
    if (root) {
        PostMessageW(root,WM_SYSCOMMAND,SC_RESTORE,0);
        SetForegroundWindow(root);
        Sleep(350);
        button=wait_companion(root); normal=slots(root);
        if (GetWindowLongW(root,GWL_STYLE)&WS_MAXIMIZEBOX) {
            PostMessageW(root,WM_SYSCOMMAND,SC_MAXIMIZE,0); Sleep(500);
            if (IsZoomed(root) && wait_companion(root)) maximized=slots(root);
        }
        PostMessageW(root,WM_SYSCOMMAND,SC_MINIMIZE,0);
        start=GetTickCount();
        while (GetTickCount()-start<5000 && (!IsIconic(root) || companion(root))) Sleep(80);
        minimized=IsIconic(root) && !companion(root);
        PostMessageW(root,WM_SYSCOMMAND,SC_RESTORE,0); Sleep(450);
        restored=!IsIconic(root) && wait_companion(root) && GetSystemMenu(root,FALSE)!=NULL;
        ok=button && (normal&4) && minimized && restored &&
           (!(GetWindowLongW(root,GWL_STYLE)&WS_MAXIMIZEBOX) || (normal==7 && maximized==7));
        PostMessageW(root,WM_CLOSE,0,0);
    }
    WaitForSingleObject(child.hProcess,9000);
    GetExitCodeProcess(child.hProcess,&exit_code); CloseHandle(child.hProcess);
done:
    wsprintfA(result,"QUOOL_FRAME_CASE %s button=%u normal=%u maximized=%u minimized=%u restored=%u pid=%lu exit=%lu pass=%u\r\n",
              name,button,normal,maximized,minimized,restored,pid,exit_code,ok);
    line(result);
    return ok;
}

static BOOL benchmark(void)
{
    WNDCLASSW wc;
    LARGE_INTEGER hz,begin,end;
    LONGLONG creation=0,paint=0,hit=0;
    HWND w;
    unsigned i;
    DWORD after,before=0,early=0;
    char out[240];
    if (!QueryPerformanceFrequency(&hz) || !GetProcessHandleCount(GetCurrentProcess(),&early)) return FALSE;
    ZeroMemory(&wc,sizeof wc); wc.lpszClassName=L"XP25.QuoolAI.FrameBenchmark"; wc.lpfnWndProc=DefWindowProcW;
    wc.hInstance=GetModuleHandleW(NULL);
    if (!RegisterClassW(&wc)) return FALSE;
    for (i=0;i<125;++i) {
        if (i==25) {
            Sleep(2000);
            if (!GetProcessHandleCount(GetCurrentProcess(),&before)) return FALSE;
            creation=paint=hit=0;
        }
        QueryPerformanceCounter(&begin);
        w=CreateWindowW(wc.lpszClassName,L"Frame benchmark",WS_OVERLAPPEDWINDOW,72,80,330,170,NULL,NULL,wc.hInstance,NULL);
        QueryPerformanceCounter(&end); creation+=end.QuadPart-begin.QuadPart;
        if (!w) return FALSE;
        ShowWindow(w,SW_SHOWNOACTIVATE);
        QueryPerformanceCounter(&begin);
        SendMessageW(w,WM_NCPAINT,1,0);
        QueryPerformanceCounter(&end); paint+=end.QuadPart-begin.QuadPart;
        QueryPerformanceCounter(&begin);
        SendMessageW(w,WM_NCHITTEST,0,MAKELPARAM(100,95));
        QueryPerformanceCounter(&end); hit+=end.QuadPart-begin.QuadPart;
        DestroyWindow(w);
    }
    UnregisterClassW(wc.lpszClassName,wc.hInstance);
    Sleep(2000);
    if (!GetProcessHandleCount(GetCurrentProcess(),&after)) return FALSE;
    wsprintfA(out,"QUOOL_FRAME_BENCH windows=100 total_create_us=%lu total_ncpaint_us=%lu total_hit_us=%lu cold_handles=%lu start_handles=%lu end_handles=%lu\r\n",
        (DWORD)(creation*1000000/hz.QuadPart),(DWORD)(paint*1000000/hz.QuadPart),
        (DWORD)(hit*1000000/hz.QuadPart),early,before,after);
    line(out);
    return after<=before+3;
}

int quool_frame_cases(void)
{
    BOOL ok=check_program(L"notepad.exe","Notepad");
    if (!check_program(L"calc.exe","Calculator")) ok=FALSE;
    if (!check_program(L"mspaint.exe","Paint")) ok=FALSE;
    if (!benchmark()) ok=FALSE;
    line(ok ? "QUOOL_FRAME_MATRIX=PASS\r\n" : "QUOOL_FRAME_MATRIX=FAIL\r\n");
    return ok ? 0 : 1;
}

/* Disposable guest comparison. Use each copy of the same native benchmark in
   the same desktop/theme. Closing a message-only broker follows WM_DESTROY. */
int quool_compare_broker(void)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION child;
    WCHAR exe[MAX_PATH], args[32];
    DWORD start;
    HWND broker;
    unsigned i,j;
    BOOL ok=TRUE;
    UINT length=GetWindowsDirectoryW(exe,MAX_PATH);
    if (!length || length>MAX_PATH-14) return 1;
    lstrcatW(exe,L"\\QuoolAI.exe");
    for (i=0;i<3;++i) {
        broker=FindWindowExW(HWND_MESSAGE,NULL,L"XP25.QuoolAI.Broker.1",NULL);
        if ((broker!=NULL)!=(i!=1) || (broker && FindWindowExW(HWND_MESSAGE,broker,L"XP25.QuoolAI.Broker.1",NULL))) {
            line("QUOOL_BENCH_UNEXPECTED_BROKER_COUNT\r\n"); return 1;
        }
        line(i==1 ? "QUOOL_BENCH_STATE=off\r\n" : "QUOOL_BENCH_STATE=on\r\n");
        if (!benchmark()) ok=FALSE;
        if (i==0) {
            if (!PostMessageW(broker,WM_CLOSE,0,0)) return 1;
        } else if (i==1) {
            ZeroMemory(&si,sizeof si);
            si.cb=sizeof si;
            for (j=0;j<2;++j) {
                lstrcpyW(args,L"QuoolAI.exe --resident");
                if (!CreateProcessW(exe,args,NULL,NULL,FALSE,0,NULL,NULL,&si,&child)) return 1;
                CloseHandle(child.hThread);
                CloseHandle(child.hProcess);
            }
        } else break;
        start=GetTickCount();
        do {
            Sleep(100);
            broker=FindWindowExW(HWND_MESSAGE,NULL,L"XP25.QuoolAI.Broker.1",NULL);
        } while ((broker!=NULL)!=(i==1) && GetTickCount()-start<15000);
    }
    line(ok ? "QUOOL_BENCH_COMPARE=PASS\r\n" : "QUOOL_BENCH_COMPARE=FAIL\r\n");
    return ok ? 0 : 1;
}
