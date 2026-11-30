/* DoctorAI NT 5.1 monitoring preview. Read-only collection under the caller's token. */
#include <windows.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "review.h"

#define MAX_PROCESSES 2048
#define WIN_SAMPLE_MS 2000
#define MAX_SAMPLE 4096

static const WCHAR run_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const WCHAR test_key[] = L"Software\\XP25\\DoctorAI\\ObserverFixture";
static const WCHAR *const protected_files[] = {
    L"ntdll.dll", L"user32.dll", L"win32k.sys", L"winlogon.exe"
};
static const char *const signal_names[] = {
    "process_start", "process_exit", "run_key_change", "protected_metadata_change",
    "audit_log_gap", "audit_log_cleared", "audit_policy_changed", "audit_service_install_attempt",
    "audit_privileged_operation", "audit_user_right_assigned"
};
enum {
    PROCESS_START, PROCESS_EXIT, RUN_CHANGED, FILE_CHANGED, AUDIT_GAP, AUDIT_CLEARED,
    AUDIT_POLICY, AUDIT_SERVICE, AUDIT_PRIVILEGE, AUDIT_RIGHT
};
enum { AVAILABLE, UNAVAILABLE, PARTIAL };

typedef struct {
    DWORD counts[ARRAYSIZE(signal_names)];
    int process, run_key, protected_files, security_log;
} Observation;

typedef struct {
    BOOL present;
    FILETIME modified;
    DWORD size_high, size_low;
} Metadata;

typedef struct {
    DWORD processes[MAX_PROCESSES];
    unsigned process_count;
    BOOL process_ready;
    HKEY watched_key;
    HANDLE changed;
    BOOL registry_ready, registry_present;
    DWORD audit_next;
    BOOL audit_ready;
    Metadata files[ARRAYSIZE(protected_files)];
    BOOL file_ready[ARRAYSIZE(protected_files)];
} Monitor;

static Monitor current;
static HWND status_field;
static WCHAR export_path[MAX_PATH], temp_path[MAX_PATH];
static DWORD sample_tick;
static BOOL serial_feed;
static const char *serial_status = "disabled";
#define WINDOW_SAMPLES 30
static Observation window_samples[WINDOW_SAMPLES];
static DWORD window_seconds[WINDOW_SAMPLES];
static unsigned window_position, window_used;

static void aggregate(const Observation *latest, DWORD seconds, Observation *aggregate, DWORD *duration)
{
    unsigned i, j;
    window_samples[window_position] = *latest;
    window_seconds[window_position] = seconds;
    window_position = (window_position + 1) % WINDOW_SAMPLES;
    if (window_used < WINDOW_SAMPLES) ++window_used;
    *aggregate = window_samples[0];
    ZeroMemory(aggregate->counts, sizeof aggregate->counts);
    *duration = 0;
    for (i = 0; i < window_used; ++i) {
        const Observation *sample = &window_samples[i];
        *duration += window_seconds[i];
        for (j = 0; j < ARRAYSIZE(signal_names); ++j) {
            aggregate->counts[j] += sample->counts[j];
            if (aggregate->counts[j] > 100000) aggregate->counts[j] = 100000;
        }
        if (aggregate->process != sample->process) aggregate->process = PARTIAL;
        if (aggregate->run_key != sample->run_key) aggregate->run_key = PARTIAL;
        if (aggregate->protected_files != sample->protected_files) aggregate->protected_files = PARTIAL;
        if (aggregate->security_log != sample->security_log) aggregate->security_log = PARTIAL;
    }
    if (*duration > 3600) *duration = 3600;
}

static int __cdecl compare_pid(const void *a, const void *b)
{
    DWORD first = *(const DWORD *)a, second = *(const DWORD *)b;
    return first < second ? -1 : first != second;
}

static BOOL process_snapshot(DWORD pids[MAX_PROCESSES], unsigned *count)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W entry;
    BOOL ok;
    if (snap == INVALID_HANDLE_VALUE) return FALSE;
    entry.dwSize = sizeof entry;
    *count = 0;
    ok = Process32FirstW(snap, &entry);
    if (ok) {
        do {
            if (*count == MAX_PROCESSES) break;
            pids[(*count)++] = entry.th32ProcessID;
        } while (Process32NextW(snap, &entry));
        ok = *count < MAX_PROCESSES && GetLastError() == ERROR_NO_MORE_FILES;
    }
    CloseHandle(snap);
    if (ok) qsort(pids, *count, sizeof *pids, compare_pid);
    return ok;
}

static void observe_processes(Monitor *monitor, Observation *sample)
{
    DWORD pids[MAX_PROCESSES];
    unsigned n, old = 0, fresh = 0;
    if (!process_snapshot(pids, &n)) {
        sample->process = UNAVAILABLE;
        monitor->process_ready = FALSE;
        return;
    }
    if (monitor->process_ready) {
        while (old < monitor->process_count && fresh < n) {
            if (pids[fresh] == monitor->processes[old]) {
                ++fresh;
                ++old;
            } else if (pids[fresh] < monitor->processes[old]) {
                ++fresh;
                ++sample->counts[PROCESS_START];
            } else {
                ++old;
                ++sample->counts[PROCESS_EXIT];
            }
        }
        sample->counts[PROCESS_START] += n - fresh;
        sample->counts[PROCESS_EXIT] += monitor->process_count - old;
    } else {
        sample->process = PARTIAL;
    }
    CopyMemory(monitor->processes, pids, n * sizeof *pids);
    monitor->process_count = n;
    monitor->process_ready = TRUE;
}

static void observe_registry(Monitor *monitor, Observation *sample, const WCHAR *path)
{
    LONG status;
    DWORD signaled;
    if (!monitor->changed) {
        monitor->changed = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!monitor->changed) {
            sample->run_key = UNAVAILABLE;
            return;
        }
    }
    if (monitor->watched_key) {
        signaled = WaitForSingleObject(monitor->changed, 0);
        if (signaled == WAIT_TIMEOUT) return;
        if (signaled == WAIT_OBJECT_0) ++sample->counts[RUN_CHANGED];
        RegCloseKey(monitor->watched_key);
        monitor->watched_key = NULL;
    }
    status = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_NOTIFY, &monitor->watched_key);
    if (status == ERROR_FILE_NOT_FOUND) {
        if (monitor->registry_ready && monitor->registry_present && !sample->counts[RUN_CHANGED])
            ++sample->counts[RUN_CHANGED];
        monitor->registry_ready = TRUE;
        monitor->registry_present = FALSE;
        sample->run_key = PARTIAL; /* Poll for creation when the key does not exist. */
        return;
    }
    if (status != ERROR_SUCCESS) {
        monitor->registry_ready = FALSE;
        sample->run_key = UNAVAILABLE;
        return;
    }
    if (monitor->registry_ready && !monitor->registry_present) ++sample->counts[RUN_CHANGED];
    monitor->registry_ready = monitor->registry_present = TRUE;
    if (RegNotifyChangeKeyValue(monitor->watched_key, FALSE, REG_NOTIFY_CHANGE_LAST_SET,
                                monitor->changed, TRUE) != ERROR_SUCCESS) {
        RegCloseKey(monitor->watched_key);
        monitor->watched_key = NULL;
        monitor->registry_ready = FALSE;
        sample->run_key = UNAVAILABLE;
    }
}

static void observe_protected(Monitor *monitor, Observation *sample)
{
    WCHAR path[MAX_PATH];
    UINT prefix = GetSystemDirectoryW(path, ARRAYSIZE(path));
    unsigned i;
    if (!prefix || prefix >= MAX_PATH - 32) {
        sample->protected_files = UNAVAILABLE;
        return;
    }
    path[prefix++] = L'\\';
    for (i = 0; i < ARRAYSIZE(protected_files); ++i) {
        Metadata next;
        WIN32_FILE_ATTRIBUTE_DATA data;
        DWORD error;
        ZeroMemory(&next, sizeof next);
        lstrcpyW(path + prefix, protected_files[i]);
        next.present = GetFileAttributesExW(path, GetFileExInfoStandard, &data);
        if (next.present) {
            next.modified = data.ftLastWriteTime;
            next.size_high = data.nFileSizeHigh;
            next.size_low = data.nFileSizeLow;
        } else {
            error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND) {
                monitor->file_ready[i] = FALSE;
                sample->protected_files = PARTIAL;
                continue;
            }
        }
        if (monitor->file_ready[i]) {
            const Metadata *old = &monitor->files[i];
            if (old->present != next.present || old->size_low != next.size_low ||
                old->size_high != next.size_high || CompareFileTime(&old->modified, &next.modified))
                ++sample->counts[FILE_CHANGED];
        } else sample->protected_files = PARTIAL;
        monitor->file_ready[i] = TRUE;
        monitor->files[i] = next;
    }
}

static void audit_signal(Observation *sample, DWORD code)
{
    switch (code & 0xffff) {
    case 517: ++sample->counts[AUDIT_CLEARED]; break;
    case 612: ++sample->counts[AUDIT_POLICY]; break;
    case 601: ++sample->counts[AUDIT_SERVICE]; break;
    case 577: case 578: ++sample->counts[AUDIT_PRIVILEGE]; break;
    case 608: ++sample->counts[AUDIT_RIGHT]; break;
    }
}

static void observe_audit(Monitor *monitor, Observation *sample)
{
    BYTE *buffer;
    HANDLE log = OpenEventLogW(NULL, L"Security");
    DWORD oldest, size, end, used, needed, pos, last;
    if (!log) {
        monitor->audit_ready = FALSE;
        sample->security_log = UNAVAILABLE;
        return;
    }
    if (!GetOldestEventLogRecord(log, &oldest) || !GetNumberOfEventLogRecords(log, &size)) {
        sample->security_log = UNAVAILABLE;
        goto close_log;
    }
    end = oldest + size;
    if (!monitor->audit_ready) {
        monitor->audit_ready = TRUE;
        monitor->audit_next = end;
        sample->security_log = PARTIAL;
        goto close_log;
    }
    if (monitor->audit_next - oldest > size) {
        ++sample->counts[AUDIT_GAP];
        monitor->audit_next = oldest;
        sample->security_log = PARTIAL;
    }
    if (monitor->audit_next == end) goto close_log;
    buffer = HeapAlloc(GetProcessHeap(), 0, 65536);
    if (!buffer) {
        sample->security_log = UNAVAILABLE;
        goto close_log;
    }
    last = monitor->audit_next;
    if (ReadEventLogW(log, EVENTLOG_SEEK_READ | EVENTLOG_FORWARDS_READ, last, buffer,
                      65536, &used, &needed)) {
        for (pos = 0; pos <= used && used - pos >= sizeof(EVENTLOGRECORD);) {
            const EVENTLOGRECORD *record = (const EVENTLOGRECORD *)(buffer + pos);
            if (record->Length < sizeof *record || record->Length > used - pos ||
                record->Length % sizeof(DWORD) || record->RecordNumber != last) break;
            audit_signal(sample, record->EventID);
            pos += record->Length;
            ++last;
        }
        monitor->audit_next = last;
        if (pos != used || last != end) sample->security_log = PARTIAL;
    } else {
        sample->security_log = PARTIAL;
        ++sample->counts[AUDIT_GAP];
        monitor->audit_ready = FALSE;
    }
    HeapFree(GetProcessHeap(), 0, buffer);
close_log:
    CloseEventLog(log);
}

static void capture(Monitor *monitor, Observation *sample, const WCHAR *registry_path)
{
    ZeroMemory(sample, sizeof *sample);
    observe_processes(monitor, sample);
    observe_registry(monitor, sample, registry_path);
    observe_protected(monitor, sample);
    observe_audit(monitor, sample);
}

static const char *state(int value)
{
    static const char *const states[] = {"available", "unavailable", "partial"};
    return states[value];
}

static int make_json(const Observation *sample, DWORD seconds, char output[MAX_SAMPLE])
{
    unsigned i;
    int n = sprintf(output, "{\"schema\":1,\"seconds\":%lu,\"sensors\":{"
        "\"process\":\"%s\",\"run_key\":\"%s\",\"protected_files\":\"%s\",\"security_log\":\"%s\"},\"signals\":{",
        seconds, state(sample->process), state(sample->run_key),
        state(sample->protected_files), state(sample->security_log));
    for (i = 0; i < ARRAYSIZE(signal_names); ++i)
        n += sprintf(output + n, "%s\"%s\":%lu", i ? "," : "", signal_names[i], sample->counts[i]);
    return n + sprintf(output + n, "}}\r\n");
}

static BOOL sample_paths(void)
{
    WCHAR profile[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, profile)) ||
        lstrlenW(profile) > MAX_PATH - 40) return FALSE;
    lstrcatW(profile, L"\\DoctorAI");
    if (!CreateDirectoryW(profile, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;
    lstrcpyW(export_path, profile);
    lstrcatW(export_path, L"\\latest.json");
    lstrcpyW(temp_path, profile);
    lstrcatW(temp_path, L"\\sample.tmp");
    return TRUE;
}

static BOOL export_sample(const Observation *sample, DWORD seconds)
{
    char json[MAX_SAMPLE];
    DWORD length, sent;
    HANDLE file;
    BOOL ok;
    length = make_json(sample, seconds, json);
    file = CreateFileW(temp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, json, length, &sent, NULL) && sent == length && FlushFileBuffers(file);
    CloseHandle(file);
    if (ok) ok = MoveFileExW(temp_path, export_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) DeleteFileW(temp_path);
    return ok;
}

static BOOL publish_console(const Observation *sample, DWORD seconds)
{
    HANDLE port = CreateFileW(L"COM2", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    COMMTIMEOUTS limits;
    DCB dcb;
    char json[MAX_SAMPLE];
    DWORD length, sent;
    BOOL ok = FALSE;
    if (port == INVALID_HANDLE_VALUE) return FALSE;
    ZeroMemory(&limits, sizeof limits);
    limits.WriteTotalTimeoutConstant = 150;
    ZeroMemory(&dcb, sizeof dcb);
    dcb.DCBlength = sizeof dcb;
    if (GetCommState(port, &dcb)) {
        dcb.BaudRate = CBR_115200;
        dcb.ByteSize = 8;
        dcb.StopBits = ONESTOPBIT;
        dcb.Parity = NOPARITY;
        dcb.fOutxCtsFlow = dcb.fOutxDsrFlow = dcb.fDsrSensitivity = dcb.fOutX = dcb.fInX = FALSE;
        dcb.fDtrControl = DTR_CONTROL_DISABLE;
        dcb.fRtsControl = RTS_CONTROL_DISABLE;
        dcb.fParity = dcb.fAbortOnError = FALSE;
        if (SetCommState(port, &dcb) && SetCommTimeouts(port, &limits)) {
            length = make_json(sample, seconds, json);
            ok = WriteFile(port, json, length, &sent, NULL) && sent == length;
        }
    }
    CloseHandle(port);
    return ok;
}

static void update_status(void)
{
    Observation sample, total;
    DWORD duration;
    char text[MAX_SAMPLE];
    DWORD now = GetTickCount(), seconds = (now - sample_tick) / 1000;
    static unsigned ticks;
    static BOOL saved;
    sample_tick = now;
    if (!seconds || seconds > 3600) seconds = WIN_SAMPLE_MS / 1000;
    capture(&current, &sample, run_key);
    aggregate(&sample, seconds, &total, &duration);
    if (!(ticks % 5)) saved = export_path[0] && export_sample(&total, duration);
    if (serial_feed && ticks == 0) serial_status = "collecting";
    ++ticks;
    if (serial_feed && ticks % WINDOW_SAMPLES == 0)
        serial_status = publish_console(&total, duration) ? "batch written" : "port unavailable";
    sprintf(text, "Monitoring active in this session\r\n\r\n"
        "Process snapshots: %s  (+%lu / -%lu)\r\n"
        "Current-user startup key: %s  (%lu changes)\r\n"
        "Protected file metadata: %s  (%lu changes)\r\n"
        "Security log reader: %s  (%lu gaps)\r\n\r\n"
        "COM2 evidence relay: %s\r\n"
        "AI connectivity: relay acknowledgment unavailable\r\n"
        "Automatic enforcement: unavailable\r\n"
        "Latest observation file: %s",
        state(sample.process), sample.counts[PROCESS_START], sample.counts[PROCESS_EXIT],
        state(sample.run_key), sample.counts[RUN_CHANGED], state(sample.protected_files),
        sample.counts[FILE_CHANGED], state(sample.security_log), sample.counts[AUDIT_GAP],
        serial_status, saved ? "saved in Local Application Data\\DoctorAI" : "unavailable");
    SetWindowTextA(status_field, text);
}

static void release_monitor(Monitor *monitor)
{
    if (monitor->watched_key) RegCloseKey(monitor->watched_key);
    if (monitor->changed) CloseHandle(monitor->changed);
}

static LRESULT CALLBACK dashboard(HWND window, UINT message, WPARAM wp, LPARAM lp)
{
    switch (message) {
    case WM_CREATE:
        status_field = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE, 12, 12, 540, 216,
                                     window, NULL, GetModuleHandleW(NULL), NULL);
        if (!status_field || !SetTimer(window, 1, WIN_SAMPLE_MS, NULL)) return -1;
        SendMessageW(status_field, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), 1);
        sample_tick = GetTickCount();
        update_status();
        return 0;
    case WM_TIMER:
        if (wp == 1) update_status();
        return 0;
    case WM_DESTROY:
        KillTimer(window, 1);
        release_monitor(&current);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

static void serial(const char *text)
{
    HANDLE device = CreateFileW(L"COM1", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD written;
    if (device == INVALID_HANDLE_VALUE) return;
    WriteFile(device, text, lstrlenA(text), &written, NULL);
    CloseHandle(device);
}

static int self_test(void)
{
    Observation baseline, changed, ended;
    HKEY fixture;
    DWORD disposition, fixture_value = 1;
    STARTUPINFOW startup;
    PROCESS_INFORMATION child;
    WCHAR path[MAX_PATH], args[] = L"DoctorAI.exe --fixture-child";
    char message[MAX_SAMPLE];
    int verdict = 1;
    ZeroMemory(&startup, sizeof startup);
    startup.cb = sizeof startup;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, test_key, 0, NULL, 0, KEY_SET_VALUE,
                        NULL, &fixture, &disposition) != ERROR_SUCCESS)
        return 1;
    if (disposition != REG_CREATED_NEW_KEY) {
        RegCloseKey(fixture);
        return 1;
    }
    capture(&current, &baseline, test_key);
    if (RegSetValueExW(fixture, L"Probe", 0, REG_DWORD, (const BYTE *)&fixture_value,
                       sizeof fixture_value) == ERROR_SUCCESS &&
        GetModuleFileNameW(NULL, path, ARRAYSIZE(path)) &&
        CreateProcessW(path, args, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child)) {
        capture(&current, &changed, test_key);
        if (WaitForSingleObject(child.hProcess, 6000) == WAIT_OBJECT_0) {
            capture(&current, &ended, test_key);
            if (changed.counts[PROCESS_START] && changed.counts[RUN_CHANGED] && ended.counts[PROCESS_EXIT])
                verdict = 0;
            make_json(&changed, 2, message);
            serial(message);
        }
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    release_monitor(&current);
    RegCloseKey(fixture);
    if (RegDeleteKeyW(HKEY_CURRENT_USER, test_key) != ERROR_SUCCESS) verdict = 1;
    if (!doctor_review_test()) verdict = 1;
    serial(verdict ? "DOCTORAI_SELFTEST=FAIL\r\n" : "DOCTORAI_SELFTEST=PASS\r\n");
    return verdict;
}

int WINAPI wWinMain(HINSTANCE module, HINSTANCE previous, LPWSTR args, int show)
{
    HANDLE single;
    WNDCLASSW wc;
    HWND window;
    MSG event;
    int result;
    (void)previous;
    if (!lstrcmpW(args, L"--fixture-child")) {
        Sleep(2000);
        return 0;
    }
    if (!lstrcmpW(args, L"--self-test")) return self_test();
    if (!lstrcmpW(args, L"--serial-test")) {
        Observation sample;
        capture(&current, &sample, run_key);
        release_monitor(&current);
        return publish_console(&sample, 2) ? 0 : 1;
    }
    serial_feed = !lstrcmpW(args, L"--serial-feed");
    if (!lstrcmpW(args, L"--status-test")) {
        HWND visible = FindWindowW(L"XP25.DoctorAI.Dashboard.1", L"DoctorAI Protection Status");
        if (!visible || !IsWindowVisible(visible)) return 1;
        serial("DOCTORAI_STATUS=VISIBLE\r\n");
        return 0;
    }
    if (!wcsncmp(args, L"--isolate ", 10) || !wcsncmp(args, L"--restore ", 10))
        return doctor_review_action(args + 10, args[2] == L'r') ? 0 : 1;
    single = CreateMutexW(NULL, FALSE, L"XP25.DoctorAI.Dashboard.1");
    if (!single || GetLastError() == ERROR_ALREADY_EXISTS) return 1;
    sample_paths();
    ZeroMemory(&wc, sizeof wc);
    wc.hInstance = module;
    wc.lpfnWndProc = dashboard;
    wc.lpszClassName = L"XP25.DoctorAI.Dashboard.1";
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hIcon = LoadIconW(module, MAKEINTRESOURCEW(1));
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    if (!RegisterClassW(&wc)) return 1;
    window = CreateWindowW(wc.lpszClassName, L"DoctorAI Protection Status", WS_OVERLAPPED |
                           WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT,
                           CW_USEDEFAULT, 550, 250, NULL, NULL, module, NULL);
    if (!window) return 1;
    ShowWindow(window, show);
    while ((result = GetMessageW(&event, NULL, 0, 0)) > 0) {
        TranslateMessage(&event);
        DispatchMessageW(&event);
    }
    CloseHandle(single);
    return result < 0 ? 1 : 0;
}
