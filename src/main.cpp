// ProxyClaw — Process-level Traffic Hijacker
// main.cpp: thin entry point. Pre-app guards (single-instance, debug
// console, logger, elevation, Winsock) live here; everything else is in
// clew::app (see app.hpp).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <WinSock2.h>
#include <Windows.h>
#include <ole2.h>
#include <shellapi.h>

#include <chrono>
#include <exception>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>

#include "app.hpp"
#include "common/debug_console_session.hpp"
#include "common/dev_hooks.hpp"
#include "common/single_instance_guard.hpp"
#include "common/winsock_session.hpp"
#include "core/exe_paths.hpp"
#include "core/log.hpp"
#include "core/scoped_exit.hpp"
#include "core/version.hpp"

// ---------------------------------------------------------------------------

static bool is_elevated() {
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    clew::unique_handle token(raw_token);

    TOKEN_ELEVATION elevation;
    if (DWORD size = 0; !GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size))
        return false;
    return elevation.TokenIsElevated == TRUE;
}

static void print_usage() {
    std::cout << "ProxyClaw " PROXYCLAW_VERSION " - Process-level Traffic Hijacker\n\n";
    std::cout << "Usage: proxyclaw [options]\n\n";
    std::cout << "Options:\n";
    std::cout << "  --gui              Launch with WebView2 GUI\n";
    std::cout << "  --devtools         Enable WebView2 DevTools (F12)\n";
    std::cout << "  --static-dir DIR   Path to static files directory\n";
    std::cout << "  --config PATH      Path to proxyclaw.json (default: <exe-dir>/proxyclaw.json)\n";
    std::cout << "  --minimized        Start hidden in system tray (used by autostart)\n";
    std::cout << "  --dev-hooks        Honour developer/test environment hooks (PROXYCLAW_DEV_URL,\n"
                 "                     PROXYCLAW_API_TOKEN, WEBVIEW2_*). Ignored otherwise in release builds.\n";
    std::cout << "  --help, -h         Show this help message\n\n";
}

// Parse arguments from the wide command line so --config and --static-dir
// retain arbitrary Unicode (e.g. Chinese install/temp paths) regardless of
// the parent console's code page.
static clew::cli_options parse_args_wide(int argc, wchar_t* argv[]) {
    clew::cli_options opts;
    if (argc <= 1 || !argv) return opts;
    std::span         args(argv, static_cast<size_t>(argc));
    auto              it = args.begin() + 1;
    while (it != args.end()) {
        std::wstring_view arg = *it++;
        if (arg == L"--gui") opts.gui_mode = true;
        else if (arg == L"--devtools") opts.devtools = true;
        else if (arg == L"--static-dir" && it != args.end()) opts.static_dir = std::filesystem::path{*it++};
        else if (arg == L"--config" && it != args.end()) opts.config_path = std::filesystem::path{*it++};
        else if (arg == L"--minimized") opts.start_minimized = true;
        else if (arg == L"--dev-hooks") opts.dev_hooks = true;
        else if (arg == L"--help" || arg == L"-h") opts.help = true;
    }
    return opts;
}

static clew::cli_options parse_args(int argc, char* argv[]) {
    int wargc = 0;
    if (LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc); wargv) {
        clew::scoped_exit free_argv{[&] { LocalFree(wargv); }};
        return parse_args_wide(wargc, wargv);
    }
    clew::cli_options opts;
    std::span         args(argv, static_cast<size_t>(argc));
    auto              it = args.begin() + 1;
    while (it != args.end()) {
        std::string_view arg = *it++;
        if (arg == "--gui") opts.gui_mode = true;
        else if (arg == "--devtools") opts.devtools = true;
        else if (arg == "--static-dir" && it != args.end()) opts.static_dir = std::filesystem::path{*it++};
        else if (arg == "--config" && it != args.end()) opts.config_path = std::filesystem::path{*it++};
        else if (arg == "--minimized") opts.start_minimized = true;
        else if (arg == "--dev-hooks") opts.dev_hooks = true;
        else if (arg == "--help" || arg == "-h") opts.help = true;
    }
    return opts;
}

static void setup_logger() {
    quill::Backend::start(clew::make_quill_backend_options());

    // Always log next to proxyclaw.exe so the file is predictable regardless of
    // launcher cwd (Task Scheduler, double-click, shell — all deposit cwd
    // somewhere different). Quill v7.5 opens files via fopen(path.string());
    // assets/proxyclaw.manifest sets activeCodePage=UTF-8 so both .string()
    // and UCRT fopen() handle arbitrary Unicode install directories.
    auto log_path = clew::exe_relative(L"proxyclaw.log").string();

    auto file_sink = quill::Frontend::create_or_get_sink<quill::RotatingFileSink>(
        log_path,
        []() {
            quill::RotatingFileSinkConfig cfg;
            cfg.set_open_mode('a');
            cfg.set_rotation_max_file_size(50 * 1024 * 1024);
            cfg.set_max_backup_files(5);
            return cfg;
        }());

    quill::PatternFormatterOptions pattern{
        "%(time) [%(log_level_short_code)] %(message)",
        "%Y-%m-%d %H:%M:%S.%Qus"};

#ifndef NDEBUG
    auto console_sink = quill::Frontend::create_or_get_sink<quill::ConsoleSink>("console");
    clew::g_logger = quill::Frontend::create_or_get_logger(
        "proxyclaw", {std::move(file_sink), std::move(console_sink)}, pattern);
#else
    clew::g_logger = quill::Frontend::create_or_get_logger(
        "proxyclaw", std::move(file_sink), pattern);
#endif
}

// Share the upstream mutex: two packet interceptors must not compete for
// the same API/relay ports or system DNS configuration after a rename.
static constexpr const wchar_t* PROXYCLAW_MUTEX_NAME   = L"Global\\Clew_SingleInstance";
static constexpr const wchar_t* PROXYCLAW_WINDOW_CLASS = L"ClewWebViewClass";

// DLL search hardening. The default search order looks in the exe directory
// first, so a DLL planted next to proxyclaw.exe under the name of a system DLL
// that is loaded later by name (shell, COM, WebView2 helpers) would run
// elevated. Restrict LoadLibrary-by-name to System32. Nothing in ProxyClaw
// loads an app-local DLL by name at runtime: WinDivert.dll (and the
// WebView2Loader.dll variant, when not linked statically) are import-table
// dependencies, resolved by the loader before main() runs, and WinDivert
// installs its driver by full path. Static imports cannot be protected from
// here — that is what the autostart directory check is for.
static void harden_dll_search() {
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        // Logged after the logger starts; keep going with the default order.
        return;
    }
    // Drop the current directory from the legacy search path as well.
    SetDllDirectoryW(L"");
}

static int run_app(int argc, char** argv, HINSTANCE hinstance, bool default_gui_mode) {
    harden_dll_search();

    clew::cli_options opts = parse_args(argc, argv);
    if (opts.help) { print_usage(); return 0; }
    if (opts.dev_hooks) clew::enable_dev_hooks();
    // Before anything (WebView2 loader included) can read them.
    const auto stripped_env = clew::strip_untrusted_environment();

    clew::single_instance_guard instance{PROXYCLAW_MUTEX_NAME};
    if (instance.already_running()) {
        instance.activate_existing(PROXYCLAW_WINDOW_CLASS);
        return 0;
    }

#ifndef NDEBUG
    clew::debug_console_session console;
#endif
    if (default_gui_mode) opts.gui_mode = true;

    setup_logger();
    PC_LOG_INFO("=== ProxyClaw {} (three-layer refactor) ===", PROXYCLAW_VERSION);
    if (clew::dev_hooks_enabled()) {
        PC_LOG_WARN("Developer/test hooks enabled (--dev-hooks or debug build): "
                    "environment overrides are honoured");
    }
    for (const auto& name : stripped_env) {
        PC_LOG_WARN("Ignoring environment variable {} (honoured only with --dev-hooks)", name);
    }

    if (!is_elevated()) {
        PC_LOG_ERROR("ProxyClaw requires administrator privileges");
        return 1;
    }
    PC_LOG_INFO("Running with administrator privileges");

    clew::winsock_session winsock;
    if (!winsock.ok()) {
        PC_LOG_ERROR("Failed to initialize Winsock");
        return 1;
    }

    // WebView2 requires STA-initialized COM before env creation, and
    // additionally uses OLE drag-drop in the host window. OleInitialize is a
    // strict superset of CoInitializeEx(STA) that also primes OLE — this is
    // what Microsoft's official WebView2APISample uses (see AppWindow.cpp).
    // Without it the --minimized path hits CO_E_NOTINITIALIZED because
    // SW_HIDE skips the SW_SHOW side-effect that would have implicitly
    // initialized the apartment.
    if (HRESULT hr = OleInitialize(nullptr); FAILED(hr)) {
        PC_LOG_ERROR("OleInitialize failed: {:#x}", static_cast<unsigned int>(hr));
        return 1;
    }
    clew::scoped_exit ole_guard{[] { OleUninitialize(); }};

    try {
        clew::app a{opts, hinstance};
        return a.run();
    } catch (const std::exception& e) {
        PC_LOG_ERROR("Startup failed: {}", clew::ensure_utf8(e.what()));
        return 1;
    }
}

#ifdef PROXYCLAW_HAS_WEBVIEW2
int WINAPI WinMain(HINSTANCE hinstance, HINSTANCE, LPSTR, int) {
    return run_app(__argc, __argv, hinstance, /*default_gui=*/true);
}
#else
int main(int argc, char* argv[]) {
    return run_app(argc, argv, GetModuleHandle(nullptr), /*default_gui=*/false);
}
#endif
