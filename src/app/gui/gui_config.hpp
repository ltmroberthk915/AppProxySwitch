// GUI-side config access helpers (load/save + rule persistence + autostart).
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "aps/config.hpp"

namespace aps::gui {

struct GuiConfigState {
    std::wstring path;
    Config cfg;
    bool loaded = false;
    // Exact bytes of the last complete load/save. A preferences-only refresh
    // must never acknowledge external edits to the rest of the document.
    std::optional<std::string> savedBytes;
};

inline bool validateGuiSave(const GuiConfigState& state,
                            const std::optional<std::string>& current, std::string* err) {
    if (!state.loaded || current != state.savedBytes) {
        if (err) *err = "配置文件已更改或读取失败。请检查文件，重新打开界面后再编辑。";
        return false;
    }
    // Validate the exact representation the engine will read, including
    // the trailing newline and the parser's maximum document size.
    Config checked;
    json::Value document;
    return json::Value::parse(state.cfg.toJson().dump() + "\n", document, err) &&
           Config::fromJson(document, checked, err, nullptr);
}

// Loads (or creates) the config at the default location.
GuiConfigState loadOrCreateConfig();

// Saves atomically; returns false + error on failure.
bool saveConfig(GuiConfigState& state, std::string* err);

// Adds/replaces a rule and saves.
bool upsertRule(GuiConfigState& state, const Rule& rule, std::string* err);
bool deleteRule(GuiConfigState& state, const std::string& ruleId, std::string* err);
std::optional<Rule> findRule(const GuiConfigState& state, const std::string& ruleId);

// HKCU Run key autostart (visible, user-initiated only).
bool setAutostart(bool enable);
bool autostartEnabled();

}  // namespace aps::gui
