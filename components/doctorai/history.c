#include "history.h"
#include <string.h>
#include <stdio.h>

/* Each ring slot is one registry value, so interruption can't split the case
   identity from its verdict. Full evidence and explanations stay on the analyst. */
#define SLOTS 64
typedef struct {
    DWORD sequence;
    SYSTEMTIME utc;
    char id[21], verdict[16], model[16];
    DWORD action;
} Entry;
static const WCHAR location[]=L"Software\\XP25\\DoctorAI\\History";
enum { OBSERVED, CONTAINED, DECLINED, ENROLLED, UNDONE };

static BOOL load(HKEY key,unsigned slot,Entry *e)
{
    WCHAR name[8];
    DWORD size=sizeof *e,type;
    wsprintfW(name,L"%u",slot);
    return !RegQueryValueExW(key,name,NULL,&type,(BYTE *)e,&size) && type==REG_BINARY &&
           size==sizeof *e && e->sequence && e->sequence%SLOTS==slot && e->action<=UNDONE &&
           !e->id[sizeof e->id-1] && !e->verdict[sizeof e->verdict-1] && !e->model[sizeof e->model-1];
}

static void append(const char *id,const char *verdict,const char *model,DWORD action)
{
    HKEY key;
    HANDLE mutex;
    Entry e;
    DWORD waited,newest=0;
    WCHAR name[8];
    unsigned i;
    mutex=CreateMutexW(NULL,FALSE,L"Local\\XP25.DoctorAI.History.1");
    if (!mutex) return;
    waited=WaitForSingleObject(mutex,2500);
    if (waited!=WAIT_OBJECT_0 && waited!=WAIT_ABANDONED) { CloseHandle(mutex); return; }
    if (RegCreateKeyExW(HKEY_CURRENT_USER,location,0,NULL,0,KEY_QUERY_VALUE|KEY_SET_VALUE,NULL,&key,NULL))
        goto done;
    for (i=0;i<SLOTS;++i) if (load(key,i,&e) && e.sequence>newest) newest=e.sequence;
    if (newest!=0xffffffffUL) {
        ZeroMemory(&e,sizeof e);
        e.sequence=newest+1;
        GetSystemTime(&e.utc);
        lstrcpynA(e.id,id,sizeof e.id);
        lstrcpynA(e.verdict,verdict,sizeof e.verdict);
        lstrcpynA(e.model,model,sizeof e.model);
        e.action=action;
        wsprintfW(name,L"%u",e.sequence%SLOTS);
        RegSetValueExW(key,name,0,REG_BINARY,(BYTE *)&e,sizeof e);
    }
    RegCloseKey(key);
done:
    ReleaseMutex(mutex);
    CloseHandle(mutex);
}

void doctor_history_receipt(const char *id,const char *verdict,const char *model,BOOL proposed,BOOL contained)
{
    append(id,verdict,model,proposed ? (contained ? CONTAINED : DECLINED) : OBSERVED);
}

void doctor_history_policy(BOOL undo)
{
    append("","","",undo ? UNDONE : ENROLLED);
}

void doctor_history_summary(char output[150])
{
    HKEY key;
    Entry e;
    unsigned i,cases=0,malicious=0,contained=0;
    lstrcpyA(output,"No local incident history");
    if (RegOpenKeyExW(HKEY_CURRENT_USER,location,0,KEY_QUERY_VALUE,&key)) return;
    for (i=0;i<SLOTS;++i) if (load(key,i,&e)) {
        if (e.id[0]) ++cases;
        if (!strcmp(e.verdict,"malicious")) ++malicious;
        if (e.action==CONTAINED) ++contained;
    }
    RegCloseKey(key);
    sprintf(output,"Recent cases: %u   Malicious: %u   Contained: %u",cases,malicious,contained);
}

static INT_PTR CALLBACK review(HWND w,UINT msg,WPARAM wp,LPARAM lp)
{
    static const char *labels[]={"Observed","Startup entry contained","Local recheck declined containment",
                                 "Owner disabled and protected a startup entry","Owner restored the saved startup entry"};
    HKEY key;
    Entry e;
    DWORD newest=0,n;
    unsigned i;
    BOOL any=FALSE;
    char row[225];
    (void)lp;
    if (msg==WM_INITDIALOG || msg==WM_TIMER) {
        if (msg==WM_INITDIALOG) SetTimer(w,1,1800,NULL);
        if (!RegOpenKeyExW(HKEY_CURRENT_USER,location,0,KEY_QUERY_VALUE,&key)) {
            for (i=0;i<SLOTS;++i) if (load(key,i,&e) && e.sequence>newest) newest=e.sequence;
            if (msg==WM_TIMER && (DWORD)GetWindowLongPtrW(w,DWLP_USER)==newest) {
                RegCloseKey(key);
                return TRUE;
            }
            SetWindowLongPtrW(w,DWLP_USER,(LONG_PTR)newest);
            SendDlgItemMessageW(w,441,LB_RESETCONTENT,0,0);
            for (i=0;i<SLOTS && i<newest;++i) {
                n=newest-i;
                if (!load(key,n%SLOTS,&e) || e.sequence!=n) continue;
                if (e.id[0])
                    sprintf(row,"%04u-%02u-%02u %02u:%02u UTC   #%s   %s   %s   %s",e.utc.wYear,e.utc.wMonth,
                            e.utc.wDay,e.utc.wHour,e.utc.wMinute,e.id,e.verdict,e.model,labels[e.action]);
                else sprintf(row,"%04u-%02u-%02u %02u:%02u UTC   %s",e.utc.wYear,e.utc.wMonth,e.utc.wDay,
                             e.utc.wHour,e.utc.wMinute,labels[e.action]);
                SendDlgItemMessageA(w,441,LB_ADDSTRING,0,(LPARAM)row);
                any=TRUE;
            }
            RegCloseKey(key);
        } else if (msg==WM_TIMER) return TRUE;
        if (!any) SendDlgItemMessageA(w,441,LB_ADDSTRING,0,(LPARAM)"No local cases have been recorded.");
        SendDlgItemMessageW(w,441,LB_SETHORIZONTALEXTENT,800,0);
        return TRUE;
    }
    if (msg==WM_COMMAND && LOWORD(wp)==IDCANCEL) { EndDialog(w,0); return TRUE; }
    return FALSE;
}

void doctor_history_open(HWND owner)
{
    DialogBoxW(GetModuleHandleW(NULL),MAKEINTRESOURCEW(440),owner,review);
}
