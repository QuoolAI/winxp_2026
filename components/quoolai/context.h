#ifndef QUOOL_CONTEXT_H
#define QUOOL_CONTEXT_H

#define QUA_BUILD 3
#define QUA_ARTICLE_MAX 4600

typedef enum {
    Q_UNKNOWN, Q_WINDOW, Q_BUTTON, Q_CHECK, Q_RADIO, Q_EDIT, Q_COMBO,
    Q_LIST, Q_TREE, Q_TAB, Q_SLIDER, Q_MENU, Q_TOOLBAR, Q_STATUS,
    Q_CAPTION, Q_ERROR, Q_LABEL, Q_MENUITEM, Q_LISTITEM, Q_TREEITEM, Q_TABITEM
} QuaRole;

typedef enum {
    Q_GENERAL, Q_DISPLAY, Q_RESOLUTION, Q_COLOR, Q_SYSTEM, Q_NETWORK,
    Q_FIREWALL, Q_DEVICES, Q_SERVICES, Q_ACCOUNTS, Q_FOLDERS, Q_EXPLORER,
    Q_TASKBAR, Q_POWER, Q_ADMIN, Q_MERLIN, Q_DISK_CACHE, Q_FILE_NAME, Q_FILE_TYPE, Q_SAVE, Q_OPEN, Q_WRAP, Q_SUPERMIUM,
    Q_SYSTEM_PERFORMANCE, Q_SYSTEM_PROFILES, Q_SYSTEM_RECOVERY, Q_TOPIC_COUNT
} QuaTopic;

/* System Properties Advanced resource IDs from sysdm.cpl. */
enum QuaSystemControl {
    Q_SYSTEM_PERFORMANCE_BUTTON = 110,
    Q_SYSTEM_RECOVERY_BUTTON = 150,
    Q_SYSTEM_PROFILES_BUTTON = 210
};

typedef struct {
    QuaTopic topic;
    QuaRole role;
    unsigned long control, help_id, version_ms, version_ls, windows_build;
    unsigned long file_identity[5], subitem;
    char app[80], window_class[80], control_class[80], image_revision[128];
} QuaContext;

typedef struct {
    const char *title, *summary, *details, *troubleshooting;
} QuaArticle;

const char *qua_role_name(QuaRole role);
const QuaArticle *qua_article(QuaTopic topic);
QuaTopic qua_display_topic(int control, QuaRole role);
QuaTopic qua_system_topic(int control, QuaRole role);
int qua_same_context(const QuaContext *a, const QuaContext *b);
int qua_prompt(const QuaContext *context, unsigned mode, char *out, unsigned capacity);

#endif
