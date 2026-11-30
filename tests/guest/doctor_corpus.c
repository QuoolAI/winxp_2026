/* Test-only executable. Observe the same native sensor routines used by the
   resident monitor while an owned, unsigned child runs a benign workload. */
#define wWinMain doctor_monitor_entry
#include "../../components/doctorai/agent.c"
#undef wWinMain
#include <winsvc.h>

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

int WINAPI wWinMain(HINSTANCE module,HINSTANCE previous,LPWSTR args,int show)
{
    HKEY fixture;
    DWORD made;
    unsigned i;
    BOOL ok=TRUE;
    (void)module; (void)previous; (void)show;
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
