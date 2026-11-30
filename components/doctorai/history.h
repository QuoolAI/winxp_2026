#ifndef DOCTORAI_HISTORY_H
#define DOCTORAI_HISTORY_H
#include <windows.h>
void doctor_history_receipt(const char *id,const char *verdict,const char *model,BOOL proposed,BOOL contained);
void doctor_history_policy(BOOL undo);
void doctor_history_summary(char output[150]);
void doctor_history_open(HWND owner);
#endif
