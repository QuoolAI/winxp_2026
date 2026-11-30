#ifndef DOCTOR_AUDIT_H
#define DOCTOR_AUDIT_H
#include <windows.h>
BOOL doctor_audit_process_rights(const EVENTLOGRECORD *record);
BOOL doctor_audit_test(void);
#endif
