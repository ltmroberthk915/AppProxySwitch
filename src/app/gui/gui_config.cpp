#include "gui_config.hpp"

#include <windows.h>

#include "aps/log.hpp"
#include "aps/path_util.hpp"
#include "aps/profile_io.hpp"
#include "aps/string_util.hpp"
#include "aps/time_util.hpp"

namespace aps::gui {

static bool readSnapshot(const std::wstring& path, std::optional<std::string>& bytes,
                         std::string* err) {
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            bytes.reset();
            return true;
        }
    }
    return loadProfileFile(path, bytes.emplace(), err);
}

GuiConfigState loadOrCreateConfig() {
    GuiConfigState st;
    st.path = defaultConfigPath();
    if (st.path.empty()) return st;
    std::string err;
    std::vector<std::string> warnings;
    bool wasDefault = false;
    const bool valid = loadConfigFile(st.path, st.cfg, &err, &warnings, &wasDefault);
    if (!valid) {
        // Back up the unparseable file (COPY, keep the original in place
        // for inspection) and continue with defaults. NOTE: with empty
        // region/class entries now tolerated by the parser, this path is
        // reserved for genuinely broken files; the data loss incident of
        // 2026-08-31 (whole config wiped by a lone "" entry) must not
        // recur.
        CopyFileW(st.path.c_str(),
                  (st.path + L"." + utf8ToWide(fileTimestamp()) + L".bak").c_str(),
                  FALSE);
        st.cfg = Config::makeDefault();
    }
    // loadConfigFile may have restored a backup. Bind the editable model to
    // the exact post-recovery bytes, even if another writer just replaced it.
    st.loaded = valid && readSnapshot(st.path, st.savedBytes, &err) &&
                st.savedBytes.has_value() != wasDefault;
    if (st.loaded && st.savedBytes) {
        json::Value doc;
        Config parsed;
        st.loaded = json::Value::parse(*st.savedBytes, doc, &err) &&
                    Config::fromJson(doc, parsed, &err, nullptr);
        if (st.loaded) st.cfg = std::move(parsed);
    }
    // The Run entry is local and user-controlled. Never enable it from JSON.
    st.cfg.ui.autostart = autostartEnabled();
    log::init(dirName(st.path) + L"\\logs", st.cfg.logging, L"aps-gui");
    if (!valid) log::wf("config invalid ({}); backed up in place, using defaults", err);
    else if (!st.loaded) log::wf("config snapshot unavailable ({}); saving disabled", err);
    else for (const auto& w : warnings) log::wf("config: {}", w);
    return st;
}

bool saveConfig(GuiConfigState& state, std::string* err) {
    state.cfg.ui.autostart = autostartEnabled();
    std::optional<std::string> current;
    if (!readSnapshot(state.path, current, err) || !validateGuiSave(state, current, err))
        return false;
    if (!saveConfigFile(state.path, state.cfg, err)) return false;
    state.savedBytes = state.cfg.toJson().dump() + "\n";
    log::configure(state.cfg.logging);
    return true;
}

bool upsertRule(GuiConfigState& state, const Rule& rule, std::string* err) {
    auto next = state;
    for (auto& r : next.cfg.rules) {
        if (r.id == rule.id) {
            r = rule;
            if (!saveConfig(next, err)) return false;
            state = std::move(next);
            return true;
        }
    }
    next.cfg.rules.push_back(rule);
    if (!saveConfig(next, err)) return false;
    state = std::move(next);
    return true;
}

bool deleteRule(GuiConfigState& state, const std::string& ruleId, std::string* err) {
    auto next = state;
    auto& rules = next.cfg.rules;
    for (auto it = rules.begin(); it != rules.end(); ++it) {
        if (it->id == ruleId) {
            rules.erase(it);
            if (!saveConfig(next, err)) return false;
            state = std::move(next);
            return true;
        }
    }
    if (err) *err = "rule not found";
    return false;
}

std::optional<Rule> findRule(const GuiConfigState& state, const std::string& ruleId) {
    for (const auto& r : state.cfg.rules) {
        if (r.id == ruleId) return r;
    }
    return std::nullopt;
}

static const wchar_t* kRunKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const wchar_t* kRunValue = L"AppProxySwitch";

bool setAutostart(bool enable) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        return false;
    }
    bool ok = true;
    if (enable) {
        const std::wstring exe = L"\"" + currentModulePath() + L"\"";
        ok = RegSetValueExW(key, kRunValue, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(exe.c_str()),
                            static_cast<DWORD>((exe.size() + 1) * sizeof(wchar_t))) ==
             ERROR_SUCCESS;
    } else {
        const LSTATUS result = RegDeleteValueW(key, kRunValue);
        ok = result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND;
    }
    RegCloseKey(key);
    return ok;
}

bool autostartEnabled() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    bool present = RegQueryValueExW(key, kRunValue, nullptr, &type, nullptr, nullptr) ==
                   ERROR_SUCCESS;
    RegCloseKey(key);
    return present;
}

}  // namespace aps::gui
