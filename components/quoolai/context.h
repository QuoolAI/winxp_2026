#ifndef QUOOL_CONTEXT_H
#define QUOOL_CONTEXT_H

#define QUA_BUILD 1
#define QUA_ARTICLE_MAX 4600

typedef enum {
    Q_UNKNOWN, Q_WINDOW, Q_BUTTON, Q_CHECK, Q_RADIO, Q_EDIT, Q_COMBO,
    Q_LIST, Q_TREE, Q_TAB, Q_SLIDER, Q_MENU, Q_TOOLBAR, Q_STATUS,
    Q_CAPTION, Q_ERROR, Q_LABEL
} QuaRole;

typedef enum {
    Q_GENERAL, Q_DISPLAY, Q_RESOLUTION, Q_COLOR, Q_SYSTEM, Q_NETWORK,
    Q_FIREWALL, Q_DEVICES, Q_SERVICES, Q_ACCOUNTS, Q_FOLDERS, Q_EXPLORER,
    Q_TASKBAR, Q_POWER, Q_ADMIN, Q_MERLIN, Q_DISK_CACHE, Q_TOPIC_COUNT
} QuaTopic;

typedef struct {
    QuaTopic topic;
    QuaRole role;
    unsigned long control, help_id, version_ms, version_ls, windows_build;
    char app[80], window_class[80], control_class[80];
} QuaContext;

typedef struct {
    const char *title, *summary, *details, *troubleshooting;
} QuaArticle;

const char *qua_role_name(QuaRole role);
const QuaArticle *qua_article(QuaTopic topic);
QuaTopic qua_display_topic(int control, QuaRole role);
int qua_same_context(const QuaContext *a, const QuaContext *b);
int qua_prompt(const QuaContext *context, unsigned mode, char *out, unsigned capacity);

#endif
