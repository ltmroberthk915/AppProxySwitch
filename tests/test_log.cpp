#include <windows.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

#include "aps/config.hpp"
#include "aps/log.hpp"
#include "testlib/appsw_test.h"

APS_TEST(log, reload_applies_level_size_and_archive_count_without_reopening_other_logs) {
    namespace fs = std::filesystem;
    using namespace aps;
    wchar_t temp[MAX_PATH]{};
    EXPECT_TRUE(GetTempPathW(MAX_PATH, temp) != 0);
    const auto dir = fs::path(temp) / (L"aps-log-rotation-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    const auto active = dir / L"aps-gui.log";
    const auto first = dir / L"aps-gui.log.1";
    const auto second = dir / L"aps-gui.log.2";
    const auto other = dir / L"aps.log.2";
    const std::string chunk(1024 * 1024, 'x');
    EXPECT_TRUE(log::init(dir.wstring(), LoggingSettings{"warn", 2, 2}, L"aps-gui"));
    std::ofstream(other) << "independent logger";
    log::i("suppressed");
    EXPECT_EQ(fs::file_size(active), 0u);
    log::w(chunk);
    log::w("still under 2 MiB");
    EXPECT_FALSE(fs::exists(first));
    log::configure(LoggingSettings{"debug", 1, 2});
    log::d(chunk);
    EXPECT_TRUE(fs::exists(first));
    log::d("rotate again");
    EXPECT_TRUE(fs::exists(second));
    log::configure(LoggingSettings{"error", 1, 1});
    EXPECT_TRUE(fs::exists(first));
    EXPECT_FALSE(fs::exists(second));
    EXPECT_TRUE(fs::exists(other));
    log::clear();
    log::w("still suppressed");
    EXPECT_EQ(fs::file_size(active), 0u);
    log::e(chunk);
    log::e("rotate after clear");
    EXPECT_TRUE(fs::exists(first));
    EXPECT_FALSE(fs::exists(second));
    EXPECT_TRUE(fs::exists(other));
    log::shutdown();
    for (const auto& path : {active, first, second, other}) fs::remove(path);
    fs::remove(dir);
}

APS_TEST(log, concurrent_reload_preserves_complete_warning_records) {
    wchar_t temp[MAX_PATH]{};
    EXPECT_TRUE(GetTempPathW(MAX_PATH, temp) != 0);
    const auto dir = std::filesystem::path(temp) /
        (L"aps-log-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(GetTickCount64()));
    EXPECT_TRUE(aps::log::init(dir.wstring(), aps::log::Level::Debug, 2, 1));
    std::atomic<bool> finished{false};
    std::thread reloader([&] {
        while (!finished.load()) {
            aps::log::configure({"debug", 2, 1});
            aps::log::configure({"warn", 3, 1});
        }
    });
    std::vector<std::thread> writers;
    for (int worker = 0; worker < 4; ++worker) {
        writers.emplace_back([worker] {
            for (int record = 0; record < 500; ++record) {
                aps::log::wf("marker worker={} record={}", worker, record);
                aps::log::df("optional-debug worker={} record={}", worker, record);
            }
        });
    }
    for (auto& writer : writers) writer.join();
    finished.store(true);
    reloader.join();
    aps::log::shutdown();
    std::ifstream input(dir / L"aps.log", std::ios::binary);
    std::string line;
    int warnings = 0;
    bool valid = true;
    while (std::getline(input, line)) {
        if (line.find("[WARN ] marker worker=") != std::string::npos) ++warnings;
        valid = valid && line.size() > 30 && line.back() == '\r' &&
            (line.find("[WARN ] marker worker=") != std::string::npos ||
             line.find("[DEBUG] optional-debug worker=") != std::string::npos);
    }
    EXPECT_EQ(warnings, 2000);
    EXPECT_TRUE(valid);
    input.close();
    std::filesystem::remove(dir / L"aps.log");
    std::filesystem::remove(dir);
}

APS_TEST_MAIN();
