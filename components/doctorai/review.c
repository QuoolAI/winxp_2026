/* Only files staged by the current user in DoctorAI's Review directory are affected. */
#include "review.h"
#include <shlobj.h>

static BOOL directory(WCHAR *path)
{
    DWORD attributes;
    if (!CreateDirectoryW(path, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;
    attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) &&
           !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
}

static BOOL review_paths(const WCHAR *id, WCHAR *review, WCHAR *quarantine)
{
    WCHAR base[MAX_PATH];
    unsigned i;
    if (lstrlenW(id) != 32) return FALSE;
    for (i = 0; i < 32; ++i)
        if (!((id[i] >= L'0' && id[i] <= L'9') || (id[i] >= L'a' && id[i] <= L'f')))
            return FALSE;
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, base)) ||
        lstrlenW(base) > MAX_PATH - 72) return FALSE;
    lstrcatW(base, L"\\DoctorAI");
    if (!directory(base)) return FALSE;
    lstrcpyW(review, base);
    lstrcatW(review, L"\\Review");
    lstrcpyW(quarantine, base);
    lstrcatW(quarantine, L"\\Quarantine");
    if (!directory(review) || !directory(quarantine)) return FALSE;
    lstrcatW(review, L"\\");
    lstrcatW(review, id);
    lstrcatW(review, L".bin");
    lstrcatW(quarantine, L"\\");
    lstrcatW(quarantine, id);
    lstrcatW(quarantine, L".bin");
    return TRUE;
}

static BOOL move_artifact(const WCHAR *from, const WCHAR *to)
{
    DWORD attr = GetFileAttributesW(from);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        return FALSE;
    /* Same-volume rename, no overwrite and no copy/delete fallback. */
    return MoveFileExW(from, to, MOVEFILE_WRITE_THROUGH);
}

BOOL doctor_review_action(const WCHAR *id, BOOL restore)
{
    WCHAR review[MAX_PATH], quarantine[MAX_PATH];
    if (!review_paths(id, review, quarantine)) return FALSE;
    if (MessageBoxW(NULL, restore ?
          L"Return this staged artifact to the DoctorAI Review directory?" :
          L"Move this staged artifact into DoctorAI Quarantine?",
          L"DoctorAI", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return FALSE;
    return restore ? move_artifact(quarantine, review) : move_artifact(review, quarantine);
}

BOOL doctor_review_test(void)
{
    WCHAR review[MAX_PATH], quarantine[MAX_PATH], id[33];
    HANDLE file;
    DWORD bytes, read = 0;
    char result[8];
    BOOL ok, quarantined = FALSE;
    wsprintfW(id, L"%08lx%08lx%08lx%08lx", GetTickCount(), GetCurrentProcessId(),
              GetCurrentThreadId(), 0x1234UL);
    if (!review_paths(id, review, quarantine)) return FALSE;
    if (GetFileAttributesW(quarantine) != INVALID_FILE_ATTRIBUTES) return FALSE;
    file = CreateFileW(review, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, "fixture", 7, &bytes, NULL) && bytes == 7;
    CloseHandle(file);
    if (ok) {
        quarantined = move_artifact(review, quarantine);
        ok = quarantined && move_artifact(quarantine, review);
        if (ok) quarantined = FALSE;
    }
    if (ok) {
        file = CreateFileW(review, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        ok = file != INVALID_HANDLE_VALUE && ReadFile(file, result, 7, &read, NULL) && read == 7;
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        if (ok) { result[7] = 0; ok = !lstrcmpA(result, "fixture"); }
    }
    if (!DeleteFileW(quarantined ? quarantine : review)) ok = FALSE;
    return ok;
}
