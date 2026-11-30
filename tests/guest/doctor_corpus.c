/* Test-only executable. Observe the same native sensor routines used by the
   resident monitor while an owned, unsigned child runs a benign workload. */
#define wWinMain doctor_monitor_entry
#include "../../components/doctorai/agent.c"
#undef wWinMain
#include <winsvc.h>
#include <psapi.h>
#include <commdlg.h>
#include <dlgs.h>

static const WCHAR *const cases[]={L"key_utility",L"game_mod_editor",L"unsigned_program",
                                  L"admin_inventory",L"debug_output",L"temporary_registry_change"};

static BOOL workload(unsigned c)
{
    HCRYPTPROV provider;
    BYTE key[16];
    WCHAR temp[MAX_PATH],file[MAX_PATH];
    HANDLE handle;
    DWORD n;
    SC_HANDLE scm,service;
    SERVICE_STATUS state;
    BOOL ok=FALSE;
    HKEY reg;
    switch(c) {
    case 0:
        if (!CryptAcquireContextW(&provider,NULL,NULL,PROV_RSA_FULL,CRYPT_VERIFYCONTEXT)) return FALSE;
        ok=CryptGenRandom(provider,sizeof key,key); /* A license token for the fixture itself. */
        SecureZeroMemory(key,sizeof key);
        CryptReleaseContext(provider,0);
        return ok;
    case 1:
        if (!GetTempPathW(MAX_PATH,temp) || !GetTempFileNameW(temp,L"mod",0,file)) return FALSE;
        handle=CreateFileW(file,GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
        if (handle!=INVALID_HANDLE_VALUE) {
            static const char mod[]="[game]\r\nplayer_color=blue\r\n";
            ok=WriteFile(handle,mod,sizeof mod-1,&n,NULL) && n==sizeof mod-1;
            CloseHandle(handle);
        }
        return DeleteFileW(file) && ok;
    case 2:
        return GetModuleHandleW(NULL)!=NULL;
    case 3:
        scm=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);
        if (!scm) return FALSE;
        service=OpenServiceW(scm,L"Eventlog",SERVICE_QUERY_STATUS);
        if (service) { ok=QueryServiceStatus(service,&state); CloseServiceHandle(service); }
        CloseServiceHandle(scm);
        return ok;
    case 4:
        OutputDebugStringW(L"DoctorAI fixture debug output");
        return TRUE;
    case 5:
        if (RegOpenKeyExW(HKEY_CURRENT_USER,test_key,0,KEY_SET_VALUE,&reg)) return FALSE;
        n=1;
        ok=!RegSetValueExW(reg,L"Temporary",0,REG_DWORD,(BYTE *)&n,sizeof n);
        if (ok) ok=!RegDeleteValueW(reg,L"Temporary");
        RegCloseKey(reg);
        return ok;
    }
    return FALSE;
}

static BOOL observe_case(unsigned c)
{
    Monitor monitor;
    Observation baseline,start,end;
    WCHAR exe[MAX_PATH],command[MAX_PATH+48];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    char json[MAX_SAMPLE],line[MAX_SAMPLE+150],label[48];
    DWORD exit_code=1,start_ms=GetTickCount(),delta;
    unsigned i;
    BOOL ok=FALSE;
    ZeroMemory(&monitor,sizeof monitor); ZeroMemory(&si,sizeof si); si.cb=sizeof si;
    if (!GetModuleFileNameW(NULL,exe,MAX_PATH)) return FALSE;
    wsprintfW(command,L"\"%s\" --benign %u",exe,c);
    capture(&monitor,&baseline,test_key);
    if (CreateProcessW(exe,command,NULL,NULL,FALSE,CREATE_SUSPENDED,NULL,NULL,&si,&pi)) {
        capture(&monitor,&start,test_key);
        ResumeThread(pi.hThread);
        if (WaitForSingleObject(pi.hProcess,30000)==WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess,&exit_code) &&
            !exit_code) {
            capture(&monitor,&end,test_key);
            for (i=0;i<ARRAYSIZE(signal_names);++i) start.counts[i]+=end.counts[i];
            delta=GetTickCount()-start_ms;
            make_json(&start,max(1,(delta+999)/1000),json);
            WideCharToMultiByte(CP_ACP,0,cases[c],-1,label,sizeof label,NULL,NULL);
            sprintf(line,"DOCTORAI_CORPUS %s %lu %s",label,delta,json);
            serial(line);
            ok=start.counts[PROCESS_START] && start.counts[PROCESS_EXIT] && (c!=5 || start.counts[RUN_CHANGED]);
        }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    release_monitor(&monitor);
    return ok;
}

static int compare_ticks(const void *a,const void *b)
{
    LONGLONG left=*(const LONGLONG *)a, right=*(const LONGLONG *)b;
    return left<right ? -1 : left>right;
}

static BOOL resources(HANDLE process,DWORD *handles,DWORD *working_set,ULONGLONG *cpu)
{
    FILETIME created,ended,kernel,user;
    ULARGE_INTEGER k,u;
    PROCESS_MEMORY_COUNTERS mem;
    mem.cb=sizeof mem;
    if (!GetProcessTimes(process,&created,&ended,&kernel,&user) ||
        !GetProcessHandleCount(process,handles) || !GetProcessMemoryInfo(process,&mem,sizeof mem)) return FALSE;
    k.LowPart=kernel.dwLowDateTime; k.HighPart=kernel.dwHighDateTime;
    u.LowPart=user.dwLowDateTime; u.HighPart=user.dwHighDateTime;
    *cpu=k.QuadPart+u.QuadPart;
    *working_set=(DWORD)mem.WorkingSetSize;
    return TRUE;
}

static BOOL benchmark(void)
{
    Monitor monitor;
    Observation sample;
    LARGE_INTEGER frequency,before,after;
    LONGLONG ticks[64];
    DWORD h0,h1,w0,w1,elapsed,started;
    ULONGLONG cpu0,cpu1;
    unsigned i;
    char line[512];
    BOOL ok=FALSE;
    ZeroMemory(&monitor,sizeof monitor);
    if (!QueryPerformanceFrequency(&frequency) || !frequency.QuadPart) return FALSE;
    for (i=0;i<8;++i) capture(&monitor,&sample,run_key);
    if (!resources(GetCurrentProcess(),&h0,&w0,&cpu0)) goto done;
    started=GetTickCount();
    for (i=0;i<ARRAYSIZE(ticks);++i) {
        if (!QueryPerformanceCounter(&before)) goto done;
        capture(&monitor,&sample,run_key);
        if (!QueryPerformanceCounter(&after) || after.QuadPart<before.QuadPart) goto done;
        ticks[i]=(after.QuadPart-before.QuadPart)*1000000/frequency.QuadPart;
        Sleep(20);
    }
    elapsed=GetTickCount()-started;
    if (!resources(GetCurrentProcess(),&h1,&w1,&cpu1)) goto done;
    qsort(ticks,ARRAYSIZE(ticks),sizeof *ticks,compare_ticks);
    sprintf(line,"DOCTORAI_PERFORMANCE {\"captures\":64,\"p50_us\":%lu,\"p95_us\":%lu,\"max_us\":%lu,"
            "\"working_set_before\":%lu,\"working_set_after\":%lu,\"handles_before\":%lu,\"handles_after\":%lu,"
            "\"process_cpu_ms\":%lu,\"elapsed_ms\":%lu}\r\n",(DWORD)ticks[31],(DWORD)ticks[60],(DWORD)ticks[63],
            w0,w1,h0,h1,(DWORD)((cpu1-cpu0)/10000),elapsed);
    serial(line);
    ok=TRUE;
done:
    release_monitor(&monitor);
    return ok;
}

static HWND await_dialog(HWND owner, const WCHAR *title, int control)
{
    DWORD started = GetTickCount();
    do {
        HWND dialog = FindWindowW(L"#32770", title);
        if (dialog && GetWindow(dialog, GW_OWNER) == owner && GetDlgItem(dialog, control) &&
            IsWindowVisible(dialog)) return dialog;
        Sleep(100);
    } while (GetTickCount() - started < 12000);
    return NULL;
}

static BOOL CALLBACK filename_edit(HWND child, LPARAM out)
{
    WCHAR name[32];
    if (IsWindowVisible(child) && GetClassNameW(child, name, ARRAYSIZE(name)) && !lstrcmpiW(name, L"Edit")) {
        *(HWND *)out = child;
        return FALSE;
    }
    return TRUE;
}

/* Operate only on the enrolled fixture executable in this private XP overlay. */
static BOOL trust_controls(void)
{
    WCHAR image[MAX_PATH];
    DWORD n, started;
    HWND dashboard = FindWindowW(L"XP25.DoctorAI.Dashboard.1", NULL), manager, picker, list;
    LRESULT row;
    DWORD_PTR result;
    HWND combo, edit;
    BOOL ok = FALSE;
    if (!dashboard || !GetDlgItem(dashboard, 413)) return FALSE;
    n = GetModuleFileNameW(NULL, image, ARRAYSIZE(image));
    if (!n || n >= ARRAYSIZE(image)) return FALSE;
    PostMessageW(dashboard, WM_COMMAND, 413, (LPARAM)GetDlgItem(dashboard, 413));
    manager = await_dialog(dashboard, L"Trusted programs", 461);
    if (!manager) return FALSE;
    serial("DOCTORAI_TRUST_UI_STEP=manager\r\n");
    list = GetDlgItem(manager, 461);
    if (SendMessageW(list, LB_FINDSTRINGEXACT, -1, (LPARAM)image) != LB_ERR) goto done;
    PostMessageW(manager, WM_COMMAND, 462, (LPARAM)GetDlgItem(manager, 462));
    picker = await_dialog(manager, L"Select the program you trust", IDOK);
    if (!picker) goto done;
    serial("DOCTORAI_TRUST_UI_STEP=picker\r\n");
    combo = GetDlgItem(picker, cmb13);
    edit = NULL;
    if (combo) EnumChildWindows(combo, filename_edit, (LPARAM)&edit);
    if (!edit) edit = GetDlgItem(picker, edt1);
    if (!edit || !SendMessageTimeoutW(edit, WM_SETTEXT, 0, (LPARAM)image,
                                      SMTO_ABORTIFHUNG | SMTO_BLOCK, 2500, &result) || !result) {
        PostMessageW(picker, WM_COMMAND, IDCANCEL, 0);
        goto done;
    }
    serial("DOCTORAI_TRUST_UI_STEP=filename\r\n");
    PostMessageW(GetDlgItem(picker, IDOK), BM_CLICK, 0, 0);
    started = GetTickCount();
    do {
        row = SendMessageW(list, LB_FINDSTRINGEXACT, -1, (LPARAM)image);
        if (row != LB_ERR) break;
        Sleep(100);
    } while (GetTickCount() - started < 12000);
    if (row == LB_ERR) {
        if (IsWindow(picker)) PostMessageW(picker, WM_COMMAND, IDCANCEL, 0);
        goto done;
    }
    doctor_trust_load();
    serial("DOCTORAI_TRUST_UI_STEP=listed\r\n");
    if (!doctor_trust_process(GetCurrentProcessId())) goto done;
    SendMessageW(list, LB_SETCURSEL, row, 0);
    SendMessageW(manager, WM_COMMAND, MAKEWPARAM(461, LBN_SELCHANGE), (LPARAM)list);
    SendMessageW(manager, WM_COMMAND, 463, (LPARAM)GetDlgItem(manager, 463));
    doctor_trust_load();
    ok = !doctor_trust_process(GetCurrentProcessId()) &&
         SendMessageW(list, LB_FINDSTRINGEXACT, -1, (LPARAM)image) == LB_ERR;
done:
    PostMessageW(manager, WM_COMMAND, IDCANCEL, 0);
    serial(ok ? "DOCTORAI_TRUST_UI=PASS\r\n" : "DOCTORAI_TRUST_UI=FAIL\r\n");
    return ok;
}

int WINAPI wWinMain(HINSTANCE module,HINSTANCE previous,LPWSTR args,int show)
{
    HKEY fixture;
    DWORD made;
    unsigned i;
    BOOL ok=TRUE;
    (void)module; (void)previous; (void)show;
    if (!lstrcmpW(args,L"--trust-ui")) {
        ok = doctor_trust_test() && trust_controls();
        serial(ok ? "DOCTORAI_TRUST_IDENTITY_AND_UI=PASS\r\n" : "DOCTORAI_TRUST_IDENTITY_AND_UI=FAIL\r\n");
        return ok ? 0 : 1;
    }
    if (!lstrcmpW(args,L"--benchmark")) return benchmark() ? 0 : 1;
    if (!wcsncmp(args,L"--benign ",9) && args[9]>=L'0' && args[9]<L'0'+(int)ARRAYSIZE(cases) && !args[10]) {
        ok=workload(args[9]-L'0');
        return ok ? 0 : 1;
    }
    if (RegCreateKeyExW(HKEY_CURRENT_USER,test_key,0,NULL,0,KEY_QUERY_VALUE|KEY_SET_VALUE,NULL,&fixture,&made)) return 1;
    if (made!=REG_CREATED_NEW_KEY) { RegCloseKey(fixture); return 1; }
    for (i=0;i<ARRAYSIZE(cases);++i) if (!observe_case(i)) ok=FALSE;
    RegCloseKey(fixture);
    if (RegDeleteKeyW(HKEY_CURRENT_USER,test_key)) ok=FALSE;
    serial(ok ? "DOCTORAI_CORPUS=PASS\r\n" : "DOCTORAI_CORPUS=FAIL\r\n");
    return ok ? 0 : 1;
}
