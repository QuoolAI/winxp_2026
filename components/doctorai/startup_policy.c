/* Opt-in protection for one explicitly disabled HKCU startup value.
   The backup stays in the user's registry. The server never chooses an address,
   value, command, executable or registry key. */
#include "startup_policy.h"
#include <wincrypt.h>
#include <string.h>
#include <stdio.h>
#include <wchar.h>

#define MAX_DATA 2048
static CRITICAL_SECTION policy_lock;
void doctor_policy_init(void) { InitializeCriticalSection(&policy_lock); }

static const WCHAR root[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const WCHAR store[] = L"Software\\XP25\\DoctorAI\\DisabledStartup";
typedef struct {
    DWORD version, type, bytes;
    WCHAR name[128];
    char id[33];
    BYTE data[MAX_DATA];
} Policy;

static BOOL random_case(char id[33])
{
    HCRYPTPROV h;
    BYTE value[16];
    unsigned i;
    BOOL ok;
    if (!CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return FALSE;
    ok = CryptGenRandom(h, sizeof value, value);
    CryptReleaseContext(h, 0);
    if (ok) for (i = 0; i < sizeof value; ++i) sprintf(id + 2*i, "%02x", value[i]);
    return ok;
}

static BOOL load(HKEY config, Policy *p)
{
    DWORD bytes = sizeof *p, type;
    ZeroMemory(p, sizeof *p);
    return RegQueryValueExW(config, L"Backup", NULL, &type, (BYTE *)p, &bytes) == ERROR_SUCCESS &&
        type == REG_BINARY && bytes == sizeof *p && p->version == 1 && p->name[0] &&
        !p->name[127] && !p->id[32] && strspn(p->id, "0123456789abcdef") == 32 &&
        p->bytes > 0 && p->bytes <= MAX_DATA && (p->type == REG_SZ || p->type == REG_EXPAND_SZ);
}

static BOOL matches(HKEY key, const Policy *p)
{
    BYTE value[MAX_DATA];
    DWORD bytes = sizeof value, type;
    return RegQueryValueExW(key,p->name,NULL,&type,value,&bytes) == ERROR_SUCCESS &&
           bytes == p->bytes && type == p->type && !memcmp(value,p->data,bytes);
}

static BOOL enroll(HKEY key, HKEY config, const WCHAR *name)
{
    Policy p;
    DWORD type;
    if (RegQueryValueExW(config,L"Backup",NULL,NULL,NULL,NULL) != ERROR_FILE_NOT_FOUND ||
        !name[0] || lstrlenW(name) > 126) return FALSE;
    ZeroMemory(&p,sizeof p);
    p.version = 1;
    lstrcpyW(p.name,name);
    p.bytes = sizeof p.data;
    if (!random_case(p.id) || RegQueryValueExW(key,name,NULL,&type,p.data,&p.bytes) ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || !p.bytes) return FALSE;
    p.type = type;
    /* Preserve exact original bytes before any write to the real startup key. */
    if (RegSetValueExW(config,L"Backup",0,REG_BINARY,(BYTE *)&p,sizeof p) || RegFlushKey(config)) return FALSE;
    if (!matches(key,&p) || RegDeleteValueW(key,name)) return FALSE;
    return RegSetValueExW(config,L"Armed",0,REG_SZ,(BYTE *)L"1",4) == ERROR_SUCCESS;
}

static BOOL armed(HKEY config)
{
    WCHAR value[2];
    DWORD bytes = sizeof value, type;
    return !RegQueryValueExW(config,L"Armed",NULL,&type,(BYTE *)value,&bytes) &&
           type == REG_SZ && bytes == sizeof value && value[0] == L'1' && !value[1];
}

static BOOL undo(HKEY key, HKEY config)
{
    Policy p;
    LONG status;
    if (!load(config,&p)) return FALSE;
    status = RegQueryValueExW(key,p.name,NULL,NULL,NULL,NULL);
    if (status != ERROR_FILE_NOT_FOUND && !matches(key,&p)) return FALSE;
    /* Disarm before restoring. A retry after interruption can finish this operation. */
    status = RegDeleteValueW(config,L"Armed");
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) return FALSE;
    if (RegFlushKey(config)) return FALSE;
    status = RegQueryValueExW(key,p.name,NULL,NULL,NULL,NULL);
    if (status == ERROR_FILE_NOT_FOUND) {
        if (RegSetValueExW(key,p.name,0,p.type,p.data,p.bytes)) return FALSE;
    } else if (!matches(key,&p)) return FALSE;
    if (RegFlushKey(key) || !matches(key,&p)) return FALSE;
    RegDeleteValueW(config,L"Contained");
    return !RegDeleteValueW(config,L"Backup");
}

static BOOL contain(HKEY key, HKEY config, const char *id)
{
    Policy p;
    SYSTEMTIME stamp;
    if (!load(config,&p) || !armed(config) || strcmp(id,p.id) || !matches(key,&p)) return FALSE;
    /* Journal the attempted change and recheck the local evidence at use time. */
    GetSystemTime(&stamp);
    if (RegSetValueExW(config,L"AttemptUTC",0,REG_BINARY,(BYTE *)&stamp,sizeof stamp) ||
        RegFlushKey(config) || !matches(key,&p) || RegDeleteValueW(key,p.name) ||
        RegQueryValueExW(key,p.name,NULL,NULL,NULL,NULL) != ERROR_FILE_NOT_FOUND) return FALSE;
    return !RegSetValueExW(config,L"Contained",0,REG_BINARY,(BYTE *)&stamp,sizeof stamp);
}

static BOOL keys(HKEY *run, HKEY *config, BOOL write)
{
    REGSAM access = KEY_QUERY_VALUE | (write ? KEY_SET_VALUE : 0);
    if (RegOpenKeyExW(HKEY_CURRENT_USER,root,0,access,run)) return FALSE;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,store,0,access,config)) {
        RegCloseKey(*run);
        return FALSE;
    }
    return TRUE;
}

const char *doctor_policy_status(void)
{
    HKEY key, config;
    Policy p;
    LONG err;
    const char *result="No startup entry enrolled.";
    if (!keys(&key,&config,FALSE)) return "No accessible enrolled startup entry.";
    EnterCriticalSection(&policy_lock);
    if (load(config,&p)) {
        err=RegQueryValueExW(key,p.name,NULL,NULL,NULL,NULL);
        if (!armed(config)) result="Saved startup entry available for Undo.";
        else if (matches(key,&p)) result="The enrolled startup entry has returned.";
        else if (err==ERROR_FILE_NOT_FOUND)
            result=!RegQueryValueExW(config,L"Contained",NULL,NULL,NULL,NULL) ?
                "Startup entry contained. Undo available." : "Enrolled startup entry is disabled.";
        else result="Current entry differs from the backup. Owner review required.";
    }
    LeaveCriticalSection(&policy_lock);
    RegCloseKey(key); RegCloseKey(config);
    return result;
}

BOOL doctor_policy_observe(char id[33])
{
    HKEY key, config;
    Policy p;
    BOOL present;
    if (!keys(&key,&config,FALSE)) return FALSE;
    present = load(config,&p) && armed(config) && matches(key,&p);
    if (present) strcpy(id,p.id);
    RegCloseKey(key); RegCloseKey(config);
    return present;
}

BOOL doctor_policy_contain(const char *id)
{
    HKEY key, config;
    BOOL ok;
    if (!keys(&key,&config,TRUE)) return FALSE;
    EnterCriticalSection(&policy_lock);
    ok = contain(key,config,id);
    LeaveCriticalSection(&policy_lock);
    RegCloseKey(key); RegCloseKey(config);
    return ok;
}

static INT_PTR CALLBACK dialog(HWND window, UINT msg, WPARAM wp, LPARAM lp)
{
    HKEY key, config;
    WCHAR name[128];
    DWORD i, chars, type;
    HWND list = GetDlgItem(window, 401);
    int selected;
    BOOL ok = FALSE;
    (void)lp;
    if (msg == WM_INITDIALOG) {
        if (!RegOpenKeyExW(HKEY_CURRENT_USER,root,0,KEY_QUERY_VALUE,&key)) {
            for (i=0; i<512; ++i) {
                LONG r;
                chars = ARRAYSIZE(name);
                r = RegEnumValueW(key,i,name,&chars,NULL,&type,NULL,NULL);
                if (r == ERROR_NO_MORE_ITEMS) break;
                if (!r && chars && chars <= 126 && (type == REG_SZ || type == REG_EXPAND_SZ))
                    SendMessageW(list,CB_ADDSTRING,0,(LPARAM)name);
            }
            RegCloseKey(key);
        }
        SendMessageW(list,CB_SETCURSEL,0,0);
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDOK) {
        selected = (int)SendMessageW(list,CB_GETCURSEL,0,0);
        if (selected != CB_ERR && SendMessageW(list,CB_GETLBTEXTLEN,selected,0) < 127 &&
            SendMessageW(list,CB_GETLBTEXT,selected,(LPARAM)name) != CB_ERR &&
            !RegCreateKeyExW(HKEY_CURRENT_USER, store,0,NULL,0,KEY_QUERY_VALUE|KEY_SET_VALUE,NULL,&config,NULL)) {
            if (!RegOpenKeyExW(HKEY_CURRENT_USER,root,0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key)) {
                EnterCriticalSection(&policy_lock);
                ok = enroll(key,config,name);
                LeaveCriticalSection(&policy_lock);
                RegCloseKey(key);
            }
            RegCloseKey(config);
        }
        if (ok) EndDialog(window,IDOK);
        else MessageBoxW(window,L"Could not disable this entry. Check the selection and undo any existing protection first.",
                         L"DoctorAI",MB_OK|MB_ICONWARNING);
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL) { EndDialog(window,IDCANCEL); return TRUE; }
    return FALSE;
}

BOOL doctor_policy_dialog(HWND owner, BOOL restore)
{
    HKEY key, config;
    Policy p;
    BOOL ok = FALSE;
    WCHAR text[300];
    if (!restore) return DialogBoxW(GetModuleHandleW(NULL),MAKEINTRESOURCEW(400),owner,dialog)==IDOK;
    if (!keys(&key,&config,TRUE)) return FALSE;
    if (load(config,&p)) {
        wsprintfW(text,L"Restore the saved startup entry \"%s\" and end its protection?",p.name);
        if (MessageBoxW(owner,text,L"DoctorAI",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2) == IDYES) {
            EnterCriticalSection(&policy_lock);
            ok = undo(key,config);
            LeaveCriticalSection(&policy_lock);
        }
    }
    RegCloseKey(key); RegCloseKey(config);
    return ok;
}

BOOL doctor_policy_test(void)
{
    HKEY key, config;
    WCHAR base[96], cfg[128], path[128];
    DWORD made;
    Policy p;
    BOOL ok = FALSE;
    wsprintfW(base,L"Software\\XP25\\DoctorAI\\Test-%08lx-%08lx",GetCurrentProcessId(),GetTickCount());
    wsprintfW(path,L"%s\\SimulatedRun",base); wsprintfW(cfg,L"%s\\LocalPolicy",base);
    if (RegCreateKeyExW(HKEY_CURRENT_USER,path,0,NULL,0,KEY_ALL_ACCESS,NULL,&key,&made)) return FALSE;
    if (made != REG_CREATED_NEW_KEY) { RegCloseKey(key); return FALSE; }
    if (!RegCreateKeyExW(HKEY_CURRENT_USER,cfg,0,NULL,0,KEY_ALL_ACCESS,NULL,&config,&made)) {
        if (!RegSetValueExW(key,L"Inert",0,REG_SZ,(BYTE *)L"fixture",16) && enroll(key,config,L"Inert") &&
            load(config,&p) && !matches(key,&p) &&
            !RegSetValueExW(key,p.name,0,p.type,p.data,p.bytes) && matches(key,&p) &&
            !contain(key,config,"different-case") && contain(key,config,p.id) &&
            !contain(key,config,p.id) && !RegSetValueExW(key,p.name,0,REG_SZ,(BYTE *)L"changed",16) &&
            !undo(key,config) && !RegDeleteValueW(key,p.name) && undo(key,config) && matches(key,&p)) ok=TRUE;
        RegCloseKey(config);
    }
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER,cfg); RegDeleteKeyW(HKEY_CURRENT_USER,path); RegDeleteKeyW(HKEY_CURRENT_USER,base);
    return ok;
}
