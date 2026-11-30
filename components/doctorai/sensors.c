#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <string.h>
#include "sensors.h"

#define TCP_LIMIT 512
#define MODULE_LIMIT 160
#define SUBJECT_LIMIT 128
#define DRIVER_LIMIT 512

typedef struct {
    DWORD local, local_port, remote, remote_port;
} Endpoints;
typedef struct {
    DWORD pid;
    FILETIME born;
    SIZE_T working_set;
    DWORD modules[MODULE_LIMIT];
    unsigned count;
    BOOL memory_ready, modules_ready;
} Subject;
static Endpoints connections[TCP_LIMIT];
static unsigned connection_count, next_subject, slot;
static BOOL tcp_ready, driver_ready;
static LPVOID last_drivers[DRIVER_LIMIT];
static DWORD driver_count;
static Subject subjects[SUBJECT_LIMIT];

static BOOL has_pair(const Endpoints *list, unsigned n, const Endpoints *pair)
{
    unsigned i;
    for (i=0; i<n; ++i) if (!memcmp(list+i,pair,sizeof *pair)) return TRUE;
    return FALSE;
}

static void observe_tcp(ExtraSample *s)
{
    union { DWORD aligned; BYTE bytes[sizeof(DWORD)+TCP_LIMIT*sizeof(MIB_TCPROW)]; } table;
    MIB_TCPTABLE *t = (MIB_TCPTABLE *)table.bytes;
    Endpoints now[TCP_LIMIT];
    DWORD size=sizeof table, result=GetTcpTable(t,&size,FALSE);
    unsigned i, count=0;
    if (result || t->dwNumEntries > TCP_LIMIT) {
        s->tcp = result == ERROR_INSUFFICIENT_BUFFER ? PARTIAL : UNAVAILABLE;
        tcp_ready=FALSE;
        return;
    }
    for (i=0; i<t->dwNumEntries; ++i) {
        MIB_TCPROW *r = t->table+i;
        Endpoints *p;
        if (r->dwState != MIB_TCP_STATE_ESTAB) continue;
        p = now+count++;
        p->local=r->dwLocalAddr; p->remote=r->dwRemoteAddr;
        p->local_port=r->dwLocalPort; p->remote_port=r->dwRemotePort;
        if (tcp_ready && !has_pair(connections,connection_count,p)) ++s->established;
    }
    s->tcp=tcp_ready ? AVAILABLE : PARTIAL;
    CopyMemory(connections,now,count*sizeof *now);
    connection_count=count; tcp_ready=TRUE;
}

static void observe_drivers(ExtraSample *s)
{
    LPVOID seen[DRIVER_LIMIT];
    DWORD bytes=0, i, j, n;
    if (!EnumDeviceDrivers(seen,sizeof seen,&bytes) || bytes>sizeof seen || bytes%sizeof *seen) {
        driver_ready=FALSE; s->drivers=UNAVAILABLE; return;
    }
    n=bytes/sizeof *seen;
    if (driver_ready) for (i=0; i<n; ++i) {
        for (j=0; j<driver_count && last_drivers[j]!=seen[i]; ++j) {}
        if (j==driver_count) ++s->driver_changes;
    }
    s->drivers=driver_ready ? AVAILABLE : PARTIAL;
    CopyMemory(last_drivers,seen,bytes); driver_count=n; driver_ready=TRUE;
}

static Subject *subject(DWORD pid, FILETIME born)
{
    unsigned i;
    Subject *entry;
    for (i=0; i<SUBJECT_LIMIT; ++i)
        if (subjects[i].pid == pid && !CompareFileTime(&subjects[i].born,&born)) return subjects+i;
    entry=subjects+slot;
    slot=(slot+1)%SUBJECT_LIMIT;
    ZeroMemory(entry,sizeof *entry); entry->pid=pid; entry->born=born;
    return entry;
}

static void observe_modules(Subject *p, ExtraSample *s)
{
    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,p->pid);
    MODULEENTRY32W m;
    unsigned n=0, j;
    DWORD bases[MODULE_LIMIT];
    if (snap==INVALID_HANDLE_VALUE) { p->modules_ready=FALSE; return; }
    m.dwSize=sizeof m;
    if (Module32FirstW(snap,&m)) {
        do {
            if (n == MODULE_LIMIT) break;
            bases[n++]=(DWORD)(ULONG_PTR)m.modBaseAddr;
        } while (Module32NextW(snap,&m));
        if (n < MODULE_LIMIT && GetLastError()==ERROR_NO_MORE_FILES) {
            if (p->modules_ready) {
                for (j=0; j<n; ++j) {
                    unsigned k;
                    for (k=0; k<p->count && p->modules[k]!=bases[j]; ++k) {}
                    if (k==p->count) ++s->module_loads;
                }
            }
            CopyMemory(p->modules,bases,n*sizeof *bases);
            p->count=n; p->modules_ready=TRUE;
        } else p->modules_ready=FALSE;
    } else p->modules_ready=FALSE;
    CloseHandle(snap);
}

void doctor_sensors(const DWORD *pids, unsigned count, ExtraSample *s)
{
    HANDLE process;
    FILETIME born, exit_time, kernel, user;
    PROCESS_MEMORY_COUNTERS mem;
    Subject *p;
    DWORD pid;
    ZeroMemory(s,sizeof *s);
    observe_tcp(s); observe_drivers(s);
    s->modules=UNAVAILABLE; s->memory=UNAVAILABLE;
    if (!count) return;
    /* Sample a single process per interval to bound the desktop cost. */
    next_subject%=count;
    pid=pids[next_subject++];
    process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
    if (!process) return;
    if (GetProcessTimes(process,&born,&exit_time,&kernel,&user)) {
        p=subject(pid,born); mem.cb=sizeof mem;
        if (GetProcessMemoryInfo(process,&mem,sizeof mem)) {
            if (p->memory_ready && mem.WorkingSetSize>p->working_set &&
                mem.WorkingSetSize-p->working_set>=16UL*1024*1024) ++s->large_growth;
            p->working_set=mem.WorkingSetSize; p->memory_ready=TRUE;
            s->memory=PARTIAL;
        }
        observe_modules(p,s);
        if (p->modules_ready) s->modules=PARTIAL;
    }
    CloseHandle(process);
}
