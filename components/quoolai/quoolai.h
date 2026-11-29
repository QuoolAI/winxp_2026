#ifndef QUOOL_AI_H
#define QUOOL_AI_H

#include <windows.h>
#include "context.h"

#define QUA_CLASS L"XP25.QuoolAI.Broker.1"
#define QUA_SELECT_MESSAGE L"XP25.QuoolAI.Select.1"
#define QUA_EXPLAIN_MESSAGE L"XP25.QuoolAI.Explain.1"

typedef struct {
    WCHAR endpoint[430], model[100];
    BOOL enabled;
} QuaSettings;

typedef struct {
    QuaContext context;
    QuaSettings settings;
    unsigned mode;
    volatile LONG cancelled;
    DWORD started;
    WCHAR text[QUA_ARTICLE_MAX];
    const WCHAR *status;
} QuaRequest;

BOOL qua_default_desktop(void);
BOOL qua_target_allowed(HWND window);
HWND qua_pick(HWND root, POINT point, RECT *rect);
BOOL qua_context(HWND root, HWND item, POINT point, QuaContext *context);
void qua_settings_load(QuaSettings *settings);
BOOL qua_settings_save(const QuaSettings *settings, const WCHAR *key, BOOL clear_key);
DWORD WINAPI qua_generate(void *request);

#endif
