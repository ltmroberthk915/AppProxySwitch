// Tray icon + context menu.
#pragma once

#include <windows.h>
#include <shellapi.h>

#include <string>

namespace aps::gui {

enum {
    kTrayCmdOpen = 5001,
    kTrayCmdEnableAll = 5002,
    kTrayCmdStop = 5003,
    kTrayCmdExit = 5004,
    kTrayCmdAbout = 5005,
};

class TrayIcon {
public:
    using NotifyIconFn = BOOL(WINAPI*)(DWORD, PNOTIFYICONDATAW);

    TrayIcon() = default;
    // Injectable only so the notification-area lifecycle can be tested
    // without touching the real desktop shell.
    explicit TrayIcon(NotifyIconFn notifyIcon) : notifyIcon_(notifyIcon) {}
    ~TrayIcon();

    bool create(HWND owner);
    // Explorer owns the notification area and discards every icon when it
    // restarts.  The local added_ flag is then stale, so this must force a
    // fresh NIM_ADD rather than going through create()'s idempotent fast path.
    bool restoreAfterTaskbarRestart();
    void remove();
    void setTooltip(const wchar_t* text);
    // Balloon notification (used once when the window is hidden to tray).
    void showBalloon(const wchar_t* title, const wchar_t* msg);
    // The caller owns the returned popup menu.
    static HMENU createMenu();
    // Shows the context menu (blocks until chosen). Returns the command id.
    int showMenu();

private:
    bool add();

    HWND owner_ = nullptr;
    bool added_ = false;
    std::wstring tooltip_;
    NotifyIconFn notifyIcon_ = Shell_NotifyIconW;
};

}  // namespace aps::gui
