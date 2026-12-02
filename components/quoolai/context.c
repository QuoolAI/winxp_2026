#include "context.h"
#include <stdio.h>
#include <string.h>

static const QuaArticle articles[] = {
    {"Windows interface help",
     "Select a control in the active window using Ctrl+Alt+F1. QuoolAI can explain known Windows settings and identify standard Win32 controls.",
     "When a setting has a built-in article, QuoolAI displays it offline. Other controls may have only a type or context ID available.",
     "If a window uses custom drawing or runs full-screen, switch to a standard window or use the application's own help."},
    {"Display Properties",
     "Display Properties sets the theme, desktop background, screen saver, appearance and display mode. Use Settings to view your monitors, screen resolution and color quality.",
     "The usable modes are chosen by the display driver and monitor. Apply previews or saves changes depending on the selected page.",
     "If a new mode makes the screen unreadable, wait for the confirmation timer to revert it. Try a supported resolution and color depth."},
    {"Screen resolution",
     "Screen resolution sets how many pixels Windows displays. Higher resolutions give you more room for windows and can make text and icons appear smaller. The slider lists modes available for the selected display.",
     "Move the slider to a resolution supported by the monitor, then choose Apply. Windows can ask you to confirm the new mode before keeping it.",
     "If the picture disappears after Apply, wait for Windows to restore the previous mode. If a mode is missing, check your display driver and monitor capabilities."},
    {"Color quality",
     "Color quality selects the number of bits used to represent each pixel. Higher color depths usually produce smoother gradients. Available choices depend on the display and driver.",
     "Leave the current setting in place unless an application requires a specific depth or you are diagnosing display problems.",
     "If the colors look wrong after a full-screen game, return to the desktop and check the current display mode."},
    {"System Properties", "System Properties shows basic Windows and computer information and groups hardware and advanced settings.",
     "Use Hardware to reach Device Manager. Advanced options include performance, user profiles, and startup and recovery.",
     "When diagnosing a startup problem, record the Windows build and the exact error before changing recovery settings."},
    {"Network Connections", "Network Connections lists the network adapters and other configured connections.",
     "An adapter's Status shows whether it is connected. Its Properties lists network clients, services and protocols.",
     "Check the link and IP configuration before changing protocols. Disabling an adapter can disconnect a remote session."},
    {"Windows Firewall", "Windows Firewall controls unsolicited incoming network traffic. Its exceptions allow specific inbound traffic when a program or service needs it.",
     "Keep the firewall enabled. Check the active connection and the scope of an exception before allowing inbound access.",
     "Check the program's listening port and existing exception first. Managed policy or the XP25 security baseline can determine the available settings."},
    {"Device Manager", "Device Manager lists installed hardware and drivers. Categories can be expanded to show individual devices.",
     "A device's Properties shows its status and driver details. Disabling or uninstalling a device can interrupt the hardware it controls.",
     "Record any error code from Device status and compare it with the hardware and driver actually installed."},
    {"Services", "Services displays installed Windows services, their current state and their configured startup behavior.",
     "Stopping a service can interrupt dependent programs. The Dependencies tab helps identify other services that rely on it.",
     "Check the System event log and service dependencies before changing its startup type."},
    {"User Accounts", "User Accounts manages local account settings. Available actions depend on whether the computer is joined to a domain and whether the current user is an administrator.",
     "Changing account type changes the user's permissions. Keep everyday work under an account with only the permissions it needs.",
     "If a setting is unavailable, check the current account type and whether domain policy applies."},
    {"Folder Options", "Folder Options controls Explorer's folder behavior and which files and file details it displays.",
     "The View tab includes file name extensions and hidden files. Showing extensions can help you recognize a file's type.",
     "If a file is hard to find, check the active folder and the hidden-file setting before changing additional options."},
    {"Windows Explorer", "Windows Explorer is the file manager. Its folder pane and address bar help you navigate drives and folders, and its main pane lists items in the current location.",
     "Commands depend on the selected item and location. Some operations require permission to modify the folder.",
     "For an access-denied error, check the location and permissions. Avoid changing permissions across a whole drive to fix a single folder."},
    {"Taskbar and Start Menu", "The taskbar switches between open programs. The Start menu provides access to programs, settings and common locations.",
     "Taskbar properties can change grouping, notification icon behavior and automatic hiding.",
     "If the taskbar appears missing, move the pointer to its screen edge and check the auto-hide setting."},
    {"Power Options", "Power Options controls when Windows turns off the display or enters a lower-power state.",
     "Standby and hibernation availability depend on the hardware and drivers. Save work before testing a different setting.",
     "If a power state is unavailable or resume fails, check hardware support and system event logs."},
    {"Administrative Tools", "Administrative Tools groups shortcuts to system consoles such as Event Viewer, Services and Computer Management.",
     "Viewing information may require fewer permissions than changing the system. Review the affected component before making a change.",
     "Start with Event Viewer when investigating a failure. Record the event source, ID and time."},
    {"MerlinAI Security & Updates", "MerlinAI's Security & Updates interface presents XP25 security and update information from the configured system.",
     "Read the update and affected component before deciding whether to apply it. Availability and results depend on the installed XP25 build.",
     "Use the installed MerlinAI status and logs to verify a reported update. QuoolAI only explains these controls."},
    {"Disk write caching", "Disk write caching can improve performance by letting the system acknowledge writes before the device has persisted them.",
     "An unexpected power loss or unsafe removal can lose recently cached writes. Consider the device type, power protection and removal practice before changing this policy.",
     "Check the device's Policies tab and use safe removal where applicable. Verify the actual setting on the device after a driver update."},
    {"File name", "This box identifies the file to open or the name to save under.",
     "You can enter a name or choose an existing file. In Save As, check the destination and extension before confirming.",
     "If Windows cannot find a file, check the current folder and file type filter."},
    {"Files of type", "This list selects a file type in the common Open or Save As dialog.",
     "Open uses the selection to filter the displayed files. In Save As the application determines which formats it supports.",
     "If an existing file is hidden, select the matching type or All files when the application offers it."},
    {"Save in Notepad", "Save writes the current text document. For a new document Notepad first asks for a file name.",
     "Saving an existing document replaces its saved contents. Use Save As to keep a separate version.",
     "Check the folder, file name and write permissions if Notepad cannot save."},
    {"Open in Notepad", "Open displays the file picker so you can load a text document into Notepad.",
     "Choose a text file and its appropriate encoding. Notepad may ask whether to save unsaved changes in the current document.",
     "Check the file type filter and encoding if a document is missing or its characters look incorrect."},
    {"Word Wrap", "Word Wrap displays long lines on multiple screen lines in Notepad.",
     "Wrapping changes how the text fits the window. It preserves the line breaks in the saved file.",
     "Use the Format menu to turn Word Wrap off when you need to view long lines horizontally."},
    {"Supermium browser window",
     "Supermium displays web pages in XP25. This part of its window uses browser-drawn controls. Windows may expose a whole page region as one item. QuoolAI uses the window type for this article and leaves the page contents private.",
     "Use the address bar to open a site or switch between open pages with the tabs. The XP25 browser shortcut starts Supermium with a reduced Windows token.",
     "If pages fail to load, check the XP25 network connection and browser gateway. QuoolAI's offline help remains available while the browser is disconnected."},
    {"Performance Options",
     "This Settings button opens Performance Options. Visual Effects controls animations, shadows and other desktop effects. The Advanced tab includes processor scheduling and virtual memory.",
     "On a slower machine, consider reducing visual effects first. The paging file affects how much memory Windows can commit. Some changes require a restart.",
     "For low virtual memory, check available disk space and the paging-file settings before reducing the file size."},
    {"User Profiles",
     "This Settings button opens the list of Windows user profiles. Profiles store settings and files associated with a Windows logon.",
     "Available actions depend on permissions and whether the profile is in use. Deleting a profile can remove locally stored files and settings, so back them up first.",
     "If you receive a temporary profile at logon, record the exact error and check the Application event log."},
    {"Startup and Recovery",
     "This Settings button opens options for the default operating system, boot-menu timeout and Windows' response to a system failure.",
     "Automatically restart controls whether Windows restarts after a system failure. Debugging information controls what Windows can write to a crash dump when the required configuration is present.",
     "If the machine restarts repeatedly, capture the stop code and check the selected crash-dump settings before changing the boot configuration."}
};

const QuaArticle *qua_article(QuaTopic topic)
{
    if (topic < Q_GENERAL || topic >= Q_TOPIC_COUNT) topic = Q_GENERAL;
    return &articles[topic];
}

const char *qua_role_name(QuaRole role)
{
    static const char *const names[] = {"Interface element", "Window", "Button",
        "Check box", "Radio button", "Text field", "Drop-down list", "List",
        "Tree view", "Tab strip", "Slider", "Menu", "Toolbar", "Status bar",
        "Window caption", "Message dialog", "Label", "Menu command", "List item", "Tree item", "Tab"};
    if (role < Q_UNKNOWN || role > Q_TABITEM) role = Q_UNKNOWN;
    return names[role];
}

QuaTopic qua_display_topic(int control, QuaRole role)
{
    if (control == 1808 && role == Q_SLIDER) return Q_RESOLUTION;
    if (control == 1807 && role == Q_COMBO) return Q_COLOR;
    return Q_DISPLAY;
}

QuaTopic qua_system_topic(int control, QuaRole role)
{
    if (role != Q_BUTTON) return Q_SYSTEM;
    switch (control) {
    case Q_SYSTEM_PERFORMANCE_BUTTON: return Q_SYSTEM_PERFORMANCE;
    case Q_SYSTEM_PROFILES_BUTTON: return Q_SYSTEM_PROFILES;
    case Q_SYSTEM_RECOVERY_BUTTON: return Q_SYSTEM_RECOVERY;
    default: return Q_SYSTEM;
    }
}

int qua_same_context(const QuaContext *a, const QuaContext *b)
{
    return a->subitem == b->subitem && !memcmp(a->file_identity,b->file_identity,sizeof a->file_identity) &&
        a->topic == b->topic && a->role == b->role && a->control == b->control &&
        a->help_id == b->help_id && a->version_ms == b->version_ms &&
        a->version_ls == b->version_ls && a->windows_build == b->windows_build &&
        !strcmp(a->image_revision,b->image_revision) && !strcmp(a->app, b->app) && !strcmp(a->window_class, b->window_class) &&
        !strcmp(a->control_class, b->control_class);
}

int qua_prompt(const QuaContext *context, unsigned mode, char *out, unsigned capacity)
{
    static const char *const requests[] = {"a short explanation", "additional details",
                                          "troubleshooting steps", "related settings"};
    const QuaArticle *article = qua_article(context->topic);
    char buffer[1500];
    int n;
    if (mode >= sizeof requests / sizeof *requests) return 0;
    /* Only constants from this file enter the model payload. */
    n = sprintf(buffer, "Provide %s for this Windows XP25 interface. Control type: %s.",
                requests[mode], qua_role_name(context->role));
    if (context->topic > Q_GENERAL && context->topic < Q_TOPIC_COUNT) {
        n += sprintf(buffer + n, "\nKnown setting: %s\nOffline reference: %s %s %s",
                     article->title, article->summary, article->details, article->troubleshooting);
    }
    if (n < 0 || (unsigned)n >= capacity) return 0;
    memcpy(out, buffer, n + 1);
    return 1;
}
