// About dialog: version, scope/limits statement, third-party licenses,
// optional autostart checkbox.
#pragma once

#include <windows.h>

namespace aps::gui {

// Preserve the machine setting when the dialog was dismissed or unchanged.
bool applyAboutAutostart(bool confirmed, bool initial, bool enabled);
void showAboutDialog(HWND parent);

}  // namespace aps::gui
