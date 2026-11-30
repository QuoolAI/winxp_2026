/* Disposable guest only. Exercise the real enrollment/undo dialogs with an
   inert Notepad entry, without using an agent backdoor or executing the entry. */
#include <windows.h>
#include <wchar.h>
#include <string.h>

static const WCHAR entry[]=L"XP25 DoctorAI laboratory Notepad";
static const WCHAR run_key[]=L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const WCHAR policy_key[]=L"Software\\XP25\\DoctorAI\\DisabledStartup";

static void report(const char *s)
{
    HANDLE h;
    DWORD used, i;
    for (i=0;i<30;++i) {
        h=CreateFileW(L"COM1",GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
        if (h!=INVALID_HANDLE_VALUE) {
            WriteFile(h,s,lstrlenA(s),&used,NULL);
            CloseHandle(h);
            break;
        }
        Sleep(100);
    }
}

static HWND dialog(HWND w,const WCHAR *title)
{
    DWORD start=GetTickCount();
    do {
        HWND d=FindWindowW(L"#32770",title);
        if (d && GetWindow(d,GW_OWNER)==w && IsWindowVisible(d)) return d;
        Sleep(100);
    } while (GetTickCount()-start<15000);
    return NULL;
}

static BOOL contains(HKEY key,const WCHAR *name,const WCHAR *expected)
{
    WCHAR value[MAX_PATH];
    DWORD bytes=sizeof value,type;
    return !RegQueryValueExW(key,name,NULL,&type,(BYTE *)value,&bytes) &&
           type==REG_SZ && bytes==((DWORD)lstrlenW(expected)+1)*sizeof(WCHAR) &&
           !memcmp(value,expected,bytes);
}

static BOOL missing(HKEY key)
{
    return RegQueryValueExW(key,entry,NULL,NULL,NULL,NULL)==ERROR_FILE_NOT_FOUND;
}

int WINAPI wWinMain(HINSTANCE instance,HINSTANCE prev,LPWSTR args,int show)
{
    HWND w=FindWindowW(L"XP25.DoctorAI.Dashboard.1",NULL), d, list;
    WCHAR system[MAX_PATH];
    DWORD bytes, start, type, count, state;
    HKEY key, policy;
    LRESULT index;
    BOOL ok=FALSE;
    (void)instance; (void)prev; (void)args; (void)show;
    if (!w || !GetSystemDirectoryW(system,MAX_PATH) || lstrlenW(system)>MAX_PATH-14) return 1;
    lstrcatW(system,L"\\notepad.exe");
    bytes=(lstrlenW(system)+1)*sizeof(WCHAR);
    if (RegOpenKeyExW(HKEY_CURRENT_USER,run_key,0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key)) return 1;
    if (!missing(key)) goto done;
    if (!RegOpenKeyExW(HKEY_CURRENT_USER,policy_key,0,KEY_QUERY_VALUE,&policy)) {
        state=RegQueryValueExW(policy,L"Backup",NULL,NULL,NULL,NULL);
        RegCloseKey(policy);
        if (state!=ERROR_FILE_NOT_FOUND) goto done;
    }
    if (RegSetValueExW(key,entry,0,REG_SZ,(BYTE *)system,bytes)) goto done;
    PostMessageW(w,WM_COMMAND,410,0);
    if (!(d=dialog(w,L"Protect a startup entry"))) goto done;
    list=GetDlgItem(d,401);
    index=SendMessageW(list,CB_FINDSTRINGEXACT,(WPARAM)-1,(LPARAM)entry);
    if (index==CB_ERR || SendMessageW(list,CB_SETCURSEL,index,0)==CB_ERR) goto done;
    PostMessageW(d,WM_COMMAND,IDOK,0);
    start=GetTickCount();
    while ((IsWindow(d) || !missing(key)) && GetTickCount()-start<15000) Sleep(150);
    if (!missing(key) || RegOpenKeyExW(HKEY_CURRENT_USER,policy_key,0,KEY_QUERY_VALUE,&policy)) goto done;
    report("DOCTORAI_LAB_ENROLLED\r\n");
    if (!RegSetValueExW(key,entry,0,REG_SZ,(BYTE *)system,bytes)) {
        start=GetTickCount();
        do {
            count=0;
            if (missing(key) && !RegQueryValueExW(policy,L"Contained",NULL,&type,NULL,&count) &&
                type==REG_BINARY && count==sizeof(SYSTEMTIME)) break;
            Sleep(350);
        } while (GetTickCount()-start<160000);
        if (missing(key) && type==REG_BINARY && count==sizeof(SYSTEMTIME)) {
            report("DOCTORAI_LAB_CONTAINED\r\n");
            PostMessageW(w,WM_COMMAND,411,0);
            if ((d=dialog(w,L"DoctorAI"))!=NULL && GetDlgItem(d,IDYES)) {
                PostMessageW(d,WM_COMMAND,IDYES,0);
                start=GetTickCount();
                while (GetTickCount()-start<18000) {
                    if (contains(key,entry,system) &&
                        RegQueryValueExW(policy,L"Backup",NULL,NULL,NULL,NULL)==ERROR_FILE_NOT_FOUND) {
                        ok=TRUE; break;
                    }
                    Sleep(150);
                }
            }
        }
    }
    RegCloseKey(policy);
    if (ok && contains(key,entry,system)) ok=!RegDeleteValueW(key,entry);
    if (ok) {
        BOOL recovered=FALSE,contained=FALSE;
        char debug[100];
        WCHAR row[256];
        int i,n;
        ok=FALSE;
        report("DOCTORAI_LAB_BYTES_RESTORED\r\n");
        PostMessageW(w,WM_COMMAND,412,0);
        if ((d=dialog(w,L"DoctorAI incident and recovery history"))!=NULL) {
            list=GetDlgItem(d,441);
            start=GetTickCount();
            do {
                n=(int)SendMessageW(list,LB_GETCOUNT,0,0);
                for (i=0;i<n && i<64;++i) {
                    LRESULT len=SendMessageW(list,LB_GETTEXTLEN,i,0);
                    if (len<0 || len>=(LRESULT)ARRAYSIZE(row) || SendMessageW(list,LB_GETTEXT,i,(LPARAM)row)==LB_ERR) continue;
                    if (wcsstr(row,L"Owner restored the saved startup entry")) recovered=TRUE;
                    if (wcsstr(row,L"Startup entry contained")) contained=TRUE;
                }
                if (recovered && contained) break;
                Sleep(150);
            } while (GetTickCount()-start<12000);
            wsprintfA(debug,"DOCTORAI_HISTORY_ROWS=%d recovered=%u contained=%u\r\n",n,recovered,contained);
            report(debug);
            PostMessageW(d,WM_COMMAND,IDCANCEL,0);
        }
        ok=recovered && contained;
        if (ok) report("DOCTORAI_LOCAL_HISTORY=PASS\r\n");
    }
done:
    RegCloseKey(key);
    report(ok ? "DOCTORAI_LAB_UNDO=PASS\r\n" : "DOCTORAI_LAB_UNDO=FAIL\r\n");
    return ok ? 0 : 1;
}
