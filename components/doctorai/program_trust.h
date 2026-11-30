#ifndef DOCTOR_PROGRAM_TRUST_H
#define DOCTOR_PROGRAM_TRUST_H
#include <windows.h>
void doctor_trust_load(void);
void doctor_trust_manage(HWND parent);
BOOL doctor_trust_process(DWORD pid);
BOOL doctor_trust_active(void);
BOOL doctor_trust_test(void);
#endif
