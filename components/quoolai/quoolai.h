#ifndef QUOOL_AI_H
#define QUOOL_AI_H

#include <windows.h>
#include "context.h"
#include "developer.h"

#define QUA_REQUEST_MS 45000UL
#define QUA_CLASS L"XP25.QuoolAI.Broker.1"
#define QUA_SELECT_MESSAGE L"XP25.QuoolAI.Select.1"
#define QUA_EXPLAIN_MESSAGE L"XP25.QuoolAI.Explain.1"

typedef struct {
    WCHAR endpoint[430], model[100], native_help[512];
    BOOL enabled;
} QuaSettings;

typedef struct {
    QuaContext context;
    QuaSettings settings;
    unsigned mode;
    WCHAR question[241];
    volatile LONG cancelled;
    DWORD started;
    WCHAR text[QUA_ARTICLE_MAX];
    const WCHAR *status;
} QuaRequest;

#define QUA_CAPTION_REFRESH (WM_APP + 20)
void qua_caption_init(HWND host, HINSTANCE module, UINT start, UINT explain);
void qua_caption_close(void);
void qua_caption_refresh(void);
int qua_accessible_role(const WCHAR *args);
BOOL qua_stock_f1(HWND root);
BOOL qua_caption_at(HWND root, POINT pt);

BOOL qua_app_description(HWND root, DWORD help, QuoolAI_Description *doc);
BOOL qua_default_desktop(void);
BOOL qua_legacy_app(const char *app);
BOOL qua_target_allowed(HWND window);
HWND qua_pick(HWND root, POINT point, RECT *rect);
BOOL qua_context(HWND root, HWND item, POINT point, QuaContext *context);
void qua_settings_load(QuaSettings *settings);
BOOL qua_settings_save(const QuaSettings *settings, const WCHAR *key, BOOL clear_key);
DWORD WINAPI qua_generate(void *request);

#endif
