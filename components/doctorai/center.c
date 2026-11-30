/* Optional panel in the XP25 Health and Updates applet, built on this branch. */
#include <windows.h>
#include <psapi.h>
#include <shellapi.h>

static BOOL monitor_path(WCHAR path[MAX_PATH])
{
    UINT len=GetSystemDirectoryW(path,MAX_PATH);
    if (!len || len>MAX_PATH-16) return FALSE;
    lstrcatW(path,L"\\DoctorAI.exe");
    return TRUE;
}

static HWND monitor(void)
{
    WCHAR path[MAX_PATH], device[MAX_PATH], image[2*MAX_PATH], drive[3];
    HWND w=FindWindowW(L"XP25.DoctorAI.Dashboard.1",NULL);
    HANDLE process;
    DWORD pid, n;
    if (!w || !GetWindowThreadProcessId(w,&pid) || !monitor_path(path)) return NULL;
    drive[0]=path[0];drive[1]=L':';drive[2]=0;
    if (!QueryDosDeviceW(drive,device,MAX_PATH) || lstrlenW(device)+lstrlenW(path+2)>=MAX_PATH) return NULL;
    lstrcatW(device,path+2);
    process=OpenProcess(PROCESS_QUERY_INFORMATION,FALSE,pid);
    if (!process) return NULL;
    n=GetProcessImageFileNameW(process,image,ARRAYSIZE(image));
    CloseHandle(process);
    if (!n || n>=ARRAYSIZE(image)) return NULL;
    return !lstrcmpiW(device,image) ? w : NULL;
}

static void refresh(HWND dialog)
{
    WCHAR status[1024];
    DWORD_PTR result;
    HWND w=monitor(), label;
    if (w && SendMessageTimeoutW(w,RegisterWindowMessageW(L"XP25.DoctorAI.Heartbeat.1"),0,0,
            SMTO_ABORTIFHUNG|SMTO_BLOCK,150,&result) && result) {
        label=FindWindowExW(w,NULL,L"STATIC",NULL);
        if (label && SendMessageTimeoutW(label,WM_GETTEXT,ARRAYSIZE(status),(LPARAM)status,
                SMTO_ABORTIFHUNG|SMTO_BLOCK,150,&result) && result) {
            SetDlgItemTextW(dialog,431,status);
            return;
        }
    }
    SetDlgItemTextW(dialog,431,L"DoctorAI monitoring status unavailable. Open protection status to start the monitor or inspect its sensors.");
}

static INT_PTR CALLBACK panel(HWND w,UINT msg,WPARAM wp,LPARAM lp)
{
    WCHAR path[MAX_PATH];
    (void)lp;
    if (msg==WM_INITDIALOG) { refresh(w); SetTimer(w,1,3000,NULL); return TRUE; }
    if (msg==WM_TIMER) { refresh(w); return TRUE; }
    if (msg==WM_COMMAND) {
        if (LOWORD(wp)==432) {
            if (!monitor_path(path) || (INT_PTR)ShellExecuteW(w,L"open",path,NULL,NULL,SW_SHOWNORMAL)<=32)
                MessageBoxW(w,L"The DoctorAI monitor could not start.",L"XP25 Security Center",MB_OK|MB_ICONWARNING);
            return TRUE;
        }
        if (LOWORD(wp)==433 || LOWORD(wp)==IDCANCEL) {
            KillTimer(w,1); EndDialog(w,LOWORD(wp)); return TRUE;
        }
    }
    return FALSE;
}

/* The caller runs the original Merlin launcher for the updates button or if
   the optional protection UI cannot be created. */
BOOL DoctorCenterHandled(HINSTANCE module,HWND owner)
{
    INT_PTR choice=DialogBoxW(module,MAKEINTRESOURCEW(430),owner,panel);
    return choice!=-1 && choice!=433;
}
