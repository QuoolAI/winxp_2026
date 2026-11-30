#ifndef QUOOLAI_DEVELOPER_H
#define QUOOLAI_DEVELOPER_H
#include <windows.h>
/* Optional local help for controls with a Win32 context ID. Install/update
   from the owning executable under the interactive user's token. */
typedef struct {
    WCHAR title[96], description[600], troubleshooting[400];
} QuoolAI_Description;

static __inline BOOL QuoolAI_TopicKey(const WCHAR *exe, DWORD help, WCHAR key[192])
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE h;
    if (!help || !exe || exe[1]!=L':') return FALSE;
    h=CreateFileW(exe,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                  NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (h==INVALID_HANDLE_VALUE) return FALSE;
    if (!GetFileInformationByHandle(h,&info)) { CloseHandle(h); return FALSE; }
    CloseHandle(h);
    if (!(info.nFileIndexLow || info.nFileIndexHigh)) return FALSE;
    wsprintfW(key,L"Software\\XP25\\QuoolAI\\Applications\\%08lx-%08lx-%08lx-%08lx-%08lx-%08lx",
              info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow,info.ftLastWriteTime.dwHighDateTime,
              info.ftLastWriteTime.dwLowDateTime,help);
    return TRUE;
}

static __inline BOOL QuoolAI_RegisterDescription(HWND item, DWORD help, const WCHAR *title,
                                                  const WCHAR *description, const WCHAR *troubleshoot)
{
    WCHAR exe[MAX_PATH], key[192];
    QuoolAI_Description doc;
    HKEY k;
    DWORD pid, n;
    BOOL ok;
    if (!item || !GetWindowThreadProcessId(item,&pid) || pid!=GetCurrentProcessId() ||
        !title || !title[0] || !description || !description[0] ||
        lstrlenW(title)>=96 || lstrlenW(description)>=600 || (troubleshoot && lstrlenW(troubleshoot)>=400)) return FALSE;
    n=GetModuleFileNameW(NULL,exe,MAX_PATH);
    if (!n || n>=MAX_PATH || !QuoolAI_TopicKey(exe,help,key) ||
        RegCreateKeyExW(HKEY_CURRENT_USER,key,0,NULL,0,KEY_SET_VALUE,NULL,&k,NULL)) return FALSE;
    ZeroMemory(&doc,sizeof doc);
    lstrcpyW(doc.title,title); lstrcpyW(doc.description,description);
    if (troubleshoot) lstrcpyW(doc.troubleshooting,troubleshoot);
    ok=!RegSetValueExW(k,L"Article",0,REG_BINARY,(BYTE *)&doc,sizeof doc);
    RegCloseKey(k);
    return ok && SetWindowContextHelpId(item,help);
}
#endif
