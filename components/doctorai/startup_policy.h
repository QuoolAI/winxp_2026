#ifndef DOCTOR_STARTUP_POLICY_H
#define DOCTOR_STARTUP_POLICY_H
#include <windows.h>
void doctor_policy_init(void);
BOOL doctor_policy_dialog(HWND owner, BOOL undo);
const char *doctor_policy_status(void);
BOOL doctor_policy_observe(char id[33]);
BOOL doctor_policy_contain(const char *id);
BOOL doctor_policy_test(void);
#endif
