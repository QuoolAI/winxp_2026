/* Owner-selected, local executable identities. Only a count leaves Windows. */
#include <windows.h>
#include <commdlg.h>
#include <psapi.h>
#include <wchar.h>
#include <string.h>
#include "program_trust.h"

#define LIMIT 32
#define LIST 461
#define ADD 462
#define REMOVE 463

typedef struct {
    DWORD volume, index_high, index_low, size_high, size_low;
    FILETIME modified;
    WCHAR path[MAX_PATH];
} Program;

static const WCHAR live_key[] = L"Software\\XP25\\DoctorAI\\TrustedPrograms";
static const WCHAR *key_path = live_key;
static Program programs[LIMIT];
static BOOL any_programs;

static void slot_name(unsigned i, WCHAR name[8])
{
    wsprintfW(name, L"%u", i);
}

void doctor_trust_load(void)
{
    HKEY key;
    unsigned i;
    any_programs = FALSE;
    ZeroMemory(programs, sizeof programs);
    if (RegOpenKeyExW(HKEY_CURRENT_USER, key_path, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return;
    for (i = 0; i < LIMIT; ++i) {
        WCHAR name[8];
        DWORD bytes = sizeof(Program), type;
        Program entry;
        slot_name(i, name);
        if (RegQueryValueExW(key, name, NULL, &type, (BYTE *)&entry, &bytes) != ERROR_SUCCESS ||
            type != REG_BINARY || bytes != sizeof entry || !entry.path[0] ||
            !wmemchr(entry.path, 0, ARRAYSIZE(entry.path))) continue;
        programs[i] = entry;
        any_programs = TRUE;
    }
    RegCloseKey(key);
}

BOOL doctor_trust_active(void)
{
    return any_programs;
}

static BOOL identity(const WCHAR *path, Program *entry)
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file;
    WCHAR drive[] = L"C:\\";
    const WCHAR *extension = wcsrchr(path, L'.');
    if (!extension || lstrcmpiW(extension, L".exe") || !path[0] || path[1] != L':' ||
        path[2] != L'\\' || lstrlenW(path) >= MAX_PATH) return FALSE;
    drive[0] = path[0];
    if (GetDriveTypeW(drive) != DRIVE_FIXED) return FALSE;
    file = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    if (!GetFileInformationByHandle(file, &info)) { CloseHandle(file); return FALSE; }
    CloseHandle(file);
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) ||
        (!info.nFileIndexLow && !info.nFileIndexHigh)) return FALSE;
    ZeroMemory(entry, sizeof *entry);
    entry->volume = info.dwVolumeSerialNumber;
    entry->index_high = info.nFileIndexHigh;
    entry->index_low = info.nFileIndexLow;
    entry->size_high = info.nFileSizeHigh;
    entry->size_low = info.nFileSizeLow;
    entry->modified = info.ftLastWriteTime;
    lstrcpyW(entry->path, path);
    return TRUE;
}

static BOOL save_slot(unsigned slot, const Program *entry)
{
    HKEY key;
    WCHAR name[8];
    DWORD status;
    if (slot >= LIMIT || RegCreateKeyExW(HKEY_CURRENT_USER, key_path, 0, NULL, 0, KEY_SET_VALUE,
                                        NULL, &key, NULL) != ERROR_SUCCESS) return FALSE;
    slot_name(slot, name);
    status = entry ? RegSetValueExW(key, name, 0, REG_BINARY, (const BYTE *)entry, sizeof *entry)
                   : RegDeleteValueW(key, name);
    RegCloseKey(key);
    doctor_trust_load();
    return status == ERROR_SUCCESS;
}

static BOOL enroll(const WCHAR *path)
{
    Program entry;
    unsigned i, slot = LIMIT;
    if (!identity(path, &entry)) return FALSE;
    for (i = 0; i < LIMIT; ++i) {
        if (!lstrcmpiW(path, programs[i].path)) { slot = i; break; }
        if (slot == LIMIT && !programs[i].path[0]) slot = i;
    }
    return save_slot(slot, &entry);
}

/* Only compare a process that runs under the same account as the monitor. */
static BOOL same_account(HANDLE process)
{
    HANDLE their_token, our_token;
    union { TOKEN_USER align; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } theirs, ours;
    DWORD size;
    BOOL same = FALSE;
    if (!OpenProcessToken(process, TOKEN_QUERY, &their_token)) return FALSE;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &our_token)) {
        if (GetTokenInformation(their_token, TokenUser, &theirs, sizeof theirs, &size) &&
            GetTokenInformation(our_token, TokenUser, &ours, sizeof ours, &size))
            same = EqualSid(theirs.align.User.Sid, ours.align.User.Sid);
        CloseHandle(our_token);
    }
    CloseHandle(their_token);
    return same;
}

BOOL doctor_trust_process(DWORD pid)
{
    WCHAR path[MAX_PATH];
    HANDLE process;
    DWORD n = 0;
    unsigned i;
    Program actual;
    if (!any_programs) return FALSE;
    process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) return FALSE;
    if (same_account(process))
        n = GetModuleFileNameExW(process, NULL, path, ARRAYSIZE(path));
    CloseHandle(process);
    if (!n || n >= ARRAYSIZE(path)) return FALSE;
    for (i = 0; i < LIMIT; ++i) {
        if (!programs[i].path[0] || lstrcmpiW(path, programs[i].path)) continue;
        return identity(path, &actual) &&
               !memcmp(&actual, &programs[i], FIELD_OFFSET(Program, path));
    }
    return FALSE;
}

static void fill(HWND dialog)
{
    unsigned i;
    HWND list = GetDlgItem(dialog, LIST);
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < LIMIT; ++i) {
        if (programs[i].path[0]) {
            LRESULT row = SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)programs[i].path);
            if (row >= 0) SendMessageW(list, LB_SETITEMDATA, (WPARAM)row, i);
        }
    }
    EnableWindow(GetDlgItem(dialog, REMOVE), FALSE);
}

static INT_PTR CALLBACK manage(HWND dialog, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) { doctor_trust_load(); fill(dialog); return TRUE; }
    if (msg != WM_COMMAND) return FALSE;
    switch (LOWORD(wp)) {
    case LIST:
        if (HIWORD(wp) == LBN_SELCHANGE) EnableWindow(GetDlgItem(dialog, REMOVE), TRUE);
        return TRUE;
    case ADD: {
        WCHAR path[MAX_PATH] = {0};
        OPENFILENAMEW file;
        ZeroMemory(&file, sizeof file);
        file.lStructSize = sizeof file;
        file.hwndOwner = dialog;
        file.lpstrFilter = L"Programs (*.exe)\0*.exe\0";
        file.lpstrFile = path;
        file.nMaxFile = ARRAYSIZE(path);
        file.lpstrTitle = L"Select the program you trust";
        file.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
        if (GetOpenFileNameW(&file) && !enroll(path))
            MessageBoxW(dialog, L"Choose a program on a fixed local disk. Up to 32 programs can be saved.",
                        L"DoctorAI", MB_OK | MB_ICONINFORMATION);
        fill(dialog);
        return TRUE;
    }
    case REMOVE: {
        LRESULT row = SendDlgItemMessageW(dialog, LIST, LB_GETCURSEL, 0, 0);
        if (row != LB_ERR && !save_slot((unsigned)SendDlgItemMessageW(dialog, LIST, LB_GETITEMDATA, row, 0), NULL))
            MessageBoxW(dialog, L"Windows could not remove this preference.", L"DoctorAI", MB_OK | MB_ICONERROR);
        fill(dialog);
        return TRUE;
    }
    case IDCANCEL: EndDialog(dialog, 0); return TRUE;
    }
    return FALSE;
}

void doctor_trust_manage(HWND parent)
{
    DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(460), parent, manage, 0);
}

BOOL doctor_trust_test(void)
{
    static const WCHAR fixture[] = L"Software\\XP25\\DoctorAI\\ProgramPreferenceTest";
    HKEY key;
    DWORD created, n;
    WCHAR path[MAX_PATH];
    BOOL ok = FALSE;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, fixture, 0, NULL, REG_OPTION_VOLATILE,
                        KEY_QUERY_VALUE, NULL, &key, &created) != ERROR_SUCCESS) return FALSE;
    RegCloseKey(key);
    if (created != REG_CREATED_NEW_KEY) return FALSE;
    key_path = fixture;
    doctor_trust_load();
    n = GetModuleFileNameW(NULL, path, ARRAYSIZE(path));
    if (n && n < ARRAYSIZE(path) && enroll(path) && doctor_trust_process(GetCurrentProcessId())) {
        programs[0].size_low ^= 1;
        ok = !doctor_trust_process(GetCurrentProcessId()) && save_slot(0, NULL) && !doctor_trust_active();
    }
    if (RegDeleteKeyW(HKEY_CURRENT_USER, fixture) != ERROR_SUCCESS) ok = FALSE;
    key_path = live_key;
    doctor_trust_load();
    return ok;
}
