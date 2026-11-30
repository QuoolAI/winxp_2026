#ifndef DOCTOR_SENSORS_H
#define DOCTOR_SENSORS_H
#include <windows.h>
enum { AVAILABLE, UNAVAILABLE, PARTIAL };
typedef struct {
    int tcp, drivers, modules, memory;
    DWORD established, driver_changes, module_loads, large_growth;
} ExtraSample;
void doctor_sensors(const DWORD *pids, unsigned count, ExtraSample *s);
#endif
