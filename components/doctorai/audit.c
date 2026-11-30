#include "audit.h"
#include <wchar.h>
#include <string.h>

/* XP SP1 msaudite.mc event 560 uses %2 (object type) and %15 (accesses).
   Resource IDs are the process-specific entries in msobjs.mc. */
static BOOL access_token(const WCHAR *text, const WCHAR *number)
{
    const WCHAR *p=text;
    unsigned n=lstrlenW(number);
    while ((p=wcsstr(p,L"%%"))!=NULL) {
        p+=2;
        if (!wcsncmp(p,number,n) && !(p[n]>=L'0' && p[n]<=L'9')) return TRUE;
    }
    return FALSE;
}

BOOL doctor_audit_process_rights(const EVENTLOGRECORD *r)
{
    const WCHAR *p, *end, *type=NULL, *access=NULL;
    unsigned i;
    DWORD limit=r->Length;
    if ((r->EventID&0xffff)!=560 || r->NumStrings<15 || limit<sizeof *r+sizeof(DWORD) ||
        r->StringOffset<sizeof *r || r->StringOffset%sizeof(WCHAR) || limit%sizeof(DWORD) ||
        *(const DWORD *)((const BYTE *)r+limit-sizeof(DWORD))!=limit) return FALSE;
    limit-=sizeof(DWORD);
    if (r->DataLength && r->DataOffset<limit) limit=r->DataOffset;
    if (r->StringOffset>=limit || limit%sizeof(WCHAR)) return FALSE;
    p=(const WCHAR *)((const BYTE *)r+r->StringOffset);
    end=(const WCHAR *)((const BYTE *)r+limit);
    for (i=1; i<=15; ++i) {
        if (i==2) type=p;
        if (i==15) access=p;
        while (p<end && *p) ++p;
        if (p==end) return FALSE;
        ++p;
    }
    return !lstrcmpiW(type,L"Process") && access_token(access,L"4481") && access_token(access,L"4485");
}

BOOL doctor_audit_test(void)
{
    union { DWORD aligned; BYTE bytes[512]; } storage;
    EVENTLOGRECORD *r=(EVENTLOGRECORD *)storage.bytes;
    WCHAR *text=(WCHAR *)(storage.bytes+sizeof *r), *access=NULL;
    unsigned i;
    ZeroMemory(&storage,sizeof storage);
    r->EventID=560; r->StringOffset=sizeof *r; r->NumStrings=15;
    for (i=1;i<=15;++i) {
        const WCHAR *field=i==2 ? L"Process" : i==15 ? L"%%4481\t%%4485" : L"-";
        if (i==15) access=text;
        lstrcpyW(text,field); text+=lstrlenW(field)+1;
    }
    r->Length=(DWORD)(((BYTE *)text-storage.bytes+3)&~3)+sizeof(DWORD);
    *(DWORD *)(storage.bytes+r->Length-sizeof(DWORD))=r->Length;
    if (!doctor_audit_process_rights(r)) return FALSE;
    access[5]=L'0';
    if (doctor_audit_process_rights(r)) return FALSE;
    r->StringOffset=r->Length;
    return !doctor_audit_process_rights(r);
}
