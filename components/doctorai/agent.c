/* DoctorAI NT 5.1 monitoring preview. Read-only collection under the caller's token. */
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <string.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "review.h"
#include "startup_policy.h"
#include "sensors.h"
#include "audit.h"
#include "history.h"
#include "program_trust.h"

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
    "audit_privileged_operation", "audit_user_right_assigned",
    "tcp_established", "driver_appeared", "module_appeared", "working_set_growth",
    "process_write_thread_rights", "denied_privileged_operation", "trusted_process_start"
};
enum {
    PROCESS_START, PROCESS_EXIT, RUN_CHANGED, FILE_CHANGED, AUDIT_GAP, AUDIT_CLEARED,
    AUDIT_POLICY, AUDIT_SERVICE, AUDIT_PRIVILEGE, AUDIT_RIGHT, TCP_ESTAB, DRIVER_APPEARED, MODULE_APPEARED, LARGE_GROWTH, PROCESS_WRITE_THREAD_RIGHTS, PRIVILEGE_DENIED, TRUSTED_PROCESS_START
};


typedef struct {
    DWORD counts[ARRAYSIZE(signal_names)];
    int process, run_key, protected_files, security_log;
    ExtraSample extra;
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
        if (aggregate->extra.tcp != sample->extra.tcp) aggregate->extra.tcp=PARTIAL;
        if (aggregate->extra.drivers != sample->extra.drivers) aggregate->extra.drivers=PARTIAL;
        if (aggregate->extra.modules != sample->extra.modules) aggregate->extra.modules=PARTIAL;
        if (aggregate->extra.memory != sample->extra.memory) aggregate->extra.memory=PARTIAL;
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
    unsigned n, old = 0, fresh = 0, inspected = 0;
    if (!process_snapshot(pids, &n)) {
        sample->process = UNAVAILABLE;
        monitor->process_ready = FALSE;
        return;
    }
    if (monitor->process_ready) {
        /* A burst can exceed the metadata-query budget. Trust counts are lower bounds. */
        while (old < monitor->process_count && fresh < n) {
            if (pids[fresh] == monitor->processes[old]) {
                ++fresh;
                ++old;
            } else if (pids[fresh] < monitor->processes[old]) {
                if (doctor_trust_active() && inspected++ < 16 && doctor_trust_process(pids[fresh]))
                    ++sample->counts[TRUSTED_PROCESS_START];
                ++fresh;
                ++sample->counts[PROCESS_START];
            } else {
                ++old;
                ++sample->counts[PROCESS_EXIT];
            }
        }
        sample->counts[PROCESS_START] += n - fresh;
        while (doctor_trust_active() && fresh < n && inspected++ < 16) {
            if (doctor_trust_process(pids[fresh++])) ++sample->counts[TRUSTED_PROCESS_START];
        }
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

static void audit_signal(Observation *sample,const EVENTLOGRECORD *record)
{
    const WCHAR *source=(const WCHAR *)((const BYTE *)record+sizeof *record);
    if (record->Length<sizeof *record+sizeof(L"Security")+sizeof(DWORD) ||
        _wcsnicmp(source,L"Security",8) || source[8] ||
        (record->EventType!=EVENTLOG_AUDIT_SUCCESS && record->EventType!=EVENTLOG_AUDIT_FAILURE)) return;
    switch (record->EventID & 0xffff) {
    case 517: ++sample->counts[AUDIT_CLEARED]; break;
    case 612: ++sample->counts[AUDIT_POLICY]; break;
    case 601: ++sample->counts[AUDIT_SERVICE]; break;
    case 560:
        if (doctor_audit_process_rights(record)) ++sample->counts[PROCESS_WRITE_THREAD_RIGHTS];
        break;
    case 577: case 578:
        ++sample->counts[AUDIT_PRIVILEGE];
        if (record->EventType==EVENTLOG_AUDIT_FAILURE) ++sample->counts[PRIVILEGE_DENIED];
        break;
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
            audit_signal(sample, record);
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
    doctor_sensors(monitor->processes, monitor->process_ready ? monitor->process_count : 0, &sample->extra);
    sample->counts[TCP_ESTAB]=sample->extra.established;
    sample->counts[DRIVER_APPEARED]=sample->extra.driver_changes;
    sample->counts[MODULE_APPEARED]=sample->extra.module_loads;
    sample->counts[LARGE_GROWTH]=sample->extra.large_growth;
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
        "\"process\":\"%s\",\"run_key\":\"%s\",\"protected_files\":\"%s\",\"security_log\":\"%s\",\"tcp\":\"%s\",\"drivers\":\"%s\",\"modules\":\"%s\",\"memory\":\"%s\"},\"signals\":{",
        seconds, state(sample->process), state(sample->run_key),
        state(sample->protected_files), state(sample->security_log), state(sample->extra.tcp),
        state(sample->extra.drivers),state(sample->extra.modules),state(sample->extra.memory));
    for (i = 0; i < ARRAYSIZE(signal_names); ++i) {
        if (i == TRUSTED_PROCESS_START && !sample->counts[i]) continue;
        n += sprintf(output + n, "%s\"%s\":%lu", i ? "," : "", signal_names[i], sample->counts[i]);
    }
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

typedef struct {
    Observation sample;
    DWORD seconds;
    char id[21], verdict[16], model[16], policy[33];
    BOOL disable, contained;
} Transmission;

static Transmission pending;
static HANDLE transmitting;
static char history_summary[150];
static char last_case[96] = "No investigation receipt";
static const char *model_status = "unknown";
static DWORD received_at;

static BOOL request_id(char hex[33])
{
    HCRYPTPROV provider;
    BYTE bytes[16];
    unsigned i;
    BOOL ok;
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return FALSE;
    ok = CryptGenRandom(provider, sizeof bytes, bytes);
    CryptReleaseContext(provider, 0);
    if (!ok) return FALSE;
    for (i = 0; i < sizeof bytes; ++i) sprintf(hex + 2*i, "%02x", bytes[i]);
    return TRUE;
}

static BOOL receipt(Transmission *job, char *line, const char *nonce)
{
    char *id, *verdict, *model;
    size_t len;
    BOOL disable = FALSE;
    if (strncmp(line, "D1 ", 3) || strncmp(line + 3, nonce, 32) || line[35] != ' ') return FALSE;
    id = line + 36;
    verdict = strchr(id, ' ');
    if (!verdict) return FALSE;
    *verdict++ = 0;
    len = strlen(id);
    if (!len || len > 19 || id[0] == '0' || strspn(id, "0123456789") != len) return FALSE;
    model = strchr(verdict, ' ');
    if (!model) return FALSE;
    *model++ = 0;
    {
        char *action = strchr(model,' ');
        if (action) {
            *action++ = 0;
            if (strcmp(verdict,"malicious") || strcmp(model,"responded") ||
                !job->policy[0] || strncmp(action,"disable:",8) || strcmp(action+8,job->policy))
                return FALSE;
            disable = TRUE;
        }
    }
    if ((strcmp(model, "unavailable") && strcmp(model, "responded")) ||
        (strcmp(verdict, "insufficient") && strcmp(verdict, "benign") &&
         strcmp(verdict, "suspicious") && strcmp(verdict, "malicious"))) return FALSE;
    job->disable = disable;
    strcpy(job->id, id); strcpy(job->verdict, verdict); strcpy(job->model, model);
    return TRUE;
}

static DWORD WINAPI publish_console(void *data)
{
    Transmission *job = data;
    HANDLE port = CreateFileW(L"COM2", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    COMMTIMEOUTS limits;
    DCB dcb;
    char frame[MAX_SAMPLE + 128], nonce[33], line[128], ch;
    DWORD length, sent, got, start, pos = 0;
    BOOL ok = FALSE;
    if (port == INVALID_HANDLE_VALUE) return FALSE;
    ZeroMemory(&limits, sizeof limits);
    limits.WriteTotalTimeoutConstant = 1200;
    limits.ReadIntervalTimeout = MAXDWORD;
    limits.ReadTotalTimeoutMultiplier = MAXDWORD;
    limits.ReadTotalTimeoutConstant = 250;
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
            if (!request_id(nonce) || !PurgeComm(port, PURGE_RXCLEAR)) goto done;
            sprintf(frame, "D1 %s ", nonce);
            length = 36 + make_json(&job->sample, job->seconds, frame + 36);
            if (job->policy[0]) {
                char *version = strstr(frame, "\"schema\":1");
                if (!version) goto done;
                version[9] = '2';
                /* Replace the final outer brace and CRLF. */
                length -= 3;
                length += sprintf(frame+length,",\"policy_id\":\"%s\"}\r\n",job->policy);
            }
            if (!WriteFile(port, frame, length, &sent, NULL) || sent != length) goto done;
            start = GetTickCount();
            while (GetTickCount() - start < 45000 && ReadFile(port, &ch, 1, &got, NULL)) {
                if (!got) continue;
                if (ch == '\n') {
                    line[pos] = 0;
                    if (pos >= 42 && receipt(job, line, nonce)) {
                        ok = TRUE;
                        if (job->disable) job->contained=doctor_policy_contain(job->policy);
                        doctor_history_receipt(job->id,job->verdict,job->model,job->disable,job->contained);
                        if (job->disable) {
                            char outcome[104];
                            length = sprintf(outcome,"R1 %s %s %s\n",nonce,job->id,
                                             job->contained ? "contained" : "declined");
                            WriteFile(port,outcome,length,&sent,NULL);
                        }
                        break;
                    }
                    pos = 0;
                } else if (ch < ' ' || ch > '~' || pos >= sizeof line - 1) break;
                else line[pos++] = ch;
            }
        }
    }
done:
    CloseHandle(port);
    return ok;
}

static void update_status(void)
{
    Observation sample, total;
    DWORD duration;
    char text[MAX_SAMPLE];
    DWORD now = GetTickCount(), seconds = (now - sample_tick) / 1000;
    static DWORD last_attempt, last_export;
    static BOOL attempted, exported, evidence_pending, saved;
    unsigned i;
    static char last_policy[33];
    char observed_policy[33] = {0};
    sample_tick = now;
    if (!seconds || seconds > 3600) seconds = WIN_SAMPLE_MS / 1000;
    capture(&current, &sample, run_key);
    doctor_policy_observe(observed_policy);
    aggregate(&sample, seconds, &total, &duration);
    for (i=0; i<ARRAYSIZE(sample.counts); ++i)
        if (sample.counts[i]) { evidence_pending=TRUE; break; }
    if (observed_policy[0] && !strcmp(observed_policy,last_policy)) evidence_pending=TRUE;
    if (!exported || now-last_export>=10000) {
        saved=export_path[0] && export_sample(&total,duration);
        last_export=now;
        exported=TRUE;
    }
    if (transmitting && WaitForSingleObject(transmitting, 0) == WAIT_OBJECT_0) {
        DWORD code;
        if (GetExitCodeThread(transmitting, &code) && code == TRUE) {
            serial_status = "analyst acknowledged";
            model_status = !strcmp(pending.model, "responded") ? "model responded" : "model unavailable";
            sprintf(last_case, "Incident #%s: %s", pending.id, pending.verdict);
            received_at = now;
            doctor_history_summary(history_summary);

        } else {
            serial_status = "no matching receipt";
            model_status = "unknown";
            evidence_pending = TRUE;
        }
        CloseHandle(transmitting);
        transmitting = NULL;
    }
    /* WM_TIMER coalesces while XP is busy. Keep due evidence pending until a
       worker is available. Unsigned differences handle tick counter wrap. */
    if (serial_feed && !transmitting && (!attempted || now-last_attempt>=60000 ||
                                        (evidence_pending && now-last_attempt>=15000))) {
        ZeroMemory(&pending,sizeof pending);
        if (*observed_policy && !strcmp(observed_policy,last_policy)) strcpy(pending.policy,observed_policy);
        pending.sample = total;
        pending.seconds = duration;
        transmitting = CreateThread(NULL, 0, publish_console, &pending, 0, NULL);
        attempted=TRUE;
        last_attempt=now;
        if (transmitting) evidence_pending=FALSE;
        serial_status = transmitting ? "awaiting analyst" : "worker unavailable";
    }
    strcpy(last_policy, observed_policy);
    sprintf(text, "Monitoring active in this session\r\n\r\n"
        "Process snapshots: %s  (+%lu / -%lu)\r\n"
        "Current-user startup key: %s  (%lu changes)\r\n"
        "Protected file metadata: %s  (%lu changes)\r\n"
        "Security log reader: %s  (%lu gaps)\r\n\r\n"
        "TCP: %s   Drivers: %s   Modules: %s   Memory: %s\r\nCOM2 evidence relay: %s\r\n"
        "AI connectivity (last receipt): %s\r\n%s\r\n"
        "Enforcement: enrolled startup entry only\r\n%s\r\n%s\r\n"
        "Latest observation file: %s",
        state(sample.process), sample.counts[PROCESS_START], sample.counts[PROCESS_EXIT],
        state(sample.run_key), sample.counts[RUN_CHANGED], state(sample.protected_files),
        sample.counts[FILE_CHANGED], state(sample.security_log), sample.counts[AUDIT_GAP],
        state(total.extra.tcp),state(total.extra.drivers),state(total.extra.modules),state(total.extra.memory),
        serial_status, received_at && now - received_at > 120000 ? "stale" : model_status, last_case, doctor_policy_status(), history_summary, saved ? "saved in Local Application Data\\DoctorAI" : "unavailable");
    SetWindowTextA(status_field, text);
}

static void release_monitor(Monitor *monitor)
{
    if (monitor->watched_key) RegCloseKey(monitor->watched_key);
    if (monitor->changed) CloseHandle(monitor->changed);
}

static LRESULT CALLBACK dashboard(HWND window, UINT message, WPARAM wp, LPARAM lp)
{
    static UINT heartbeat;
    if (heartbeat && message==heartbeat) return GetTickCount()-sample_tick < 15000;
    switch (message) {
    case WM_CREATE:
        heartbeat=RegisterWindowMessageW(L"XP25.DoctorAI.Heartbeat.1");
        status_field = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE, 12, 12, 514, 245,
                                     window, NULL, GetModuleHandleW(NULL), NULL);
        if (!status_field || !SetTimer(window, 1, WIN_SAMPLE_MS, NULL)) return -1;
        SendMessageW(status_field, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), 1);
        CreateWindowW(L"BUTTON",L"Protect a startup entry...",WS_CHILD|WS_VISIBLE|WS_TABSTOP,
                      12,265,175,26,window,(HMENU)410,GetModuleHandleW(NULL),NULL);
        CreateWindowW(L"BUTTON",L"Undo startup protection",WS_CHILD|WS_VISIBLE|WS_TABSTOP,
                      197,265,185,26,window,(HMENU)411,GetModuleHandleW(NULL),NULL);
        CreateWindowW(L"BUTTON",L"Incident history...",WS_CHILD|WS_VISIBLE|WS_TABSTOP,386,265,135,26,
                      window,(HMENU)412,GetModuleHandleW(NULL),NULL);
        CreateWindowW(L"BUTTON", L"Trusted programs...", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                      12, 298, 175, 26, window, (HMENU)413, GetModuleHandleW(NULL), NULL);
        doctor_trust_load();
        doctor_history_summary(history_summary);
        sample_tick = GetTickCount();
        update_status();
        return 0;
    case WM_TIMER:
        if (wp == 1) update_status();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp)==413) { doctor_trust_manage(window); return 0; }
        if (LOWORD(wp)==412) { doctor_history_open(window); return 0; }
        if (LOWORD(wp)==410 || LOWORD(wp)==411) {
            if (doctor_policy_dialog(window,LOWORD(wp)==411)) {
                doctor_history_policy(LOWORD(wp)==411);
                doctor_history_summary(history_summary);
            } else if (LOWORD(wp)==411)
                MessageBoxW(window,L"No change was made. A different current value must be reviewed before Undo.",
                            L"DoctorAI",MB_OK|MB_ICONINFORMATION);
            return 0;
        }
        break;
    case WM_CLOSE:
        ShowWindow(window, SW_HIDE);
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
        CreateProcessW(path, args, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &child)) {
        capture(&current, &changed, test_key);
        ResumeThread(child.hThread);
        if (WaitForSingleObject(child.hProcess, 30000) == WAIT_OBJECT_0) {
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
    if (!doctor_trust_test()) verdict = 1;
    else serial("DOCTORAI_PROGRAM_TRUST=PASS\r\n");
    if (!doctor_review_test() || !doctor_policy_test() || !doctor_audit_test()) verdict = 1;
    else serial("DOCTORAI_POLICY_ROUNDTRIP=PASS\r\n");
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
    doctor_policy_init();
    if (!lstrcmpW(args, L"--fixture-child")) return 0;
    if (!lstrcmpW(args, L"--self-test")) return self_test();
    if (!lstrcmpW(args, L"--serial-test")) {
        capture(&current, &pending.sample, run_key);
        pending.seconds = 2;
        release_monitor(&current);
        if (!publish_console(&pending)) return 1;
        serial("DOCTORAI_ANALYST_RECEIPT=PASS\r\n");
        return 0;
    }
    serial_feed = !lstrcmpW(args, L"--serial-feed");
    if (!lstrcmpW(args, L"--receipt-test")) {
        char value[2048];
        DWORD_PTR count;
        HWND top = FindWindowW(L"XP25.DoctorAI.Dashboard.1", NULL);
        HWND field = FindWindowExW(top, NULL, L"STATIC", NULL);
        DWORD start = GetTickCount();
        if (!top || !field) return 1;
        do {
            if (SendMessageTimeoutA(field, WM_GETTEXT, sizeof value, (LPARAM)value,
                    SMTO_ABORTIFHUNG | SMTO_BLOCK, 300, &count) && count && strstr(value, "Incident #")) {
                serial("DOCTORAI_ANALYST_RECEIPT=PASS\r\n");
                return 0;
            }
            Sleep(500);
        } while (GetTickCount()-start < 125000);
        return 1;
    }
    if (!lstrcmpW(args,L"--center-test")) {
        HWND center=FindWindowW(L"#32770",L"XP25 Security Center");
        WCHAR caption[1000];
        DWORD_PTR used;
        if (!center || !SendMessageTimeoutW(GetDlgItem(center,431),WM_GETTEXT,ARRAYSIZE(caption),(LPARAM)caption,
                SMTO_ABORTIFHUNG|SMTO_BLOCK,500,&used) || !used ||
            !wcsstr(caption,L"Monitoring active in this session")) return 1;
        serial("DOCTORAI_CENTER=VISIBLE\r\n");
        return 0;
    }
    if (!lstrcmpW(args, L"--status-test")) {
        HWND visible = FindWindowW(L"XP25.DoctorAI.Dashboard.1", L"DoctorAI Protection Status");
        if (!visible || !IsWindowVisible(visible)) return 1;
        serial("DOCTORAI_STATUS=VISIBLE\r\n");
        return 0;
    }
    if (!wcsncmp(args, L"--isolate ", 10) || !wcsncmp(args, L"--restore ", 10))
        return doctor_review_action(args + 10, args[2] == L'r') ? 0 : 1;
    single = CreateMutexW(NULL, FALSE, L"XP25.DoctorAI.Dashboard.1");
    if (!single) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        window = FindWindowW(L"XP25.DoctorAI.Dashboard.1", NULL);
        if (window && !serial_feed) {
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        }
        CloseHandle(single);
        return window ? 0 : 1;
    }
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
                           CW_USEDEFAULT, 550, 379, NULL, NULL, module, NULL);
    if (!window) return 1;
    if (!serial_feed) ShowWindow(window, show);
    while ((result = GetMessageW(&event, NULL, 0, 0)) > 0) {
        TranslateMessage(&event);
        DispatchMessageW(&event);
    }
    CloseHandle(single);
    return result < 0 ? 1 : 0;
}
