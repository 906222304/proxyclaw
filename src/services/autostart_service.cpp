#include "services/autostart_service.hpp"

#include <array>
#include <cwchar>
#include <filesystem>
#include <format>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WINSOCKAPI_
#include <winsock2.h>
#endif
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <taskschd.h>

#include "common/api_exception.hpp"
#include "core/exe_paths.hpp"
#include "core/log.hpp"
#include "core/path_trust.hpp"
#include "core/scoped_exit.hpp"
#include "core/utf8_utils.hpp"

namespace clew {
namespace {

namespace fs = std::filesystem;

constexpr std::wstring_view TASK_NAME = L"ProxyClawAutoStart";
constexpr std::string_view  MINIMIZED_FLAG = "--minimized";
constexpr DWORD             PROCESS_NOT_STARTED = (std::numeric_limits<DWORD>::max)();

struct schtasks_result {
    DWORD       exit_code     = PROCESS_NOT_STARTED;
    DWORD       win32_error   = ERROR_SUCCESS;
    std::string stdout_text;
    std::string stderr_text;

    [[nodiscard]] bool launched() const noexcept {
        return win32_error == ERROR_SUCCESS;
    }

    [[nodiscard]] bool succeeded() const noexcept {
        return launched() && exit_code == 0;
    }

    [[nodiscard]] std::string output_text() const {
        if (stdout_text.empty()) return stderr_text;
        if (stderr_text.empty()) return stdout_text;
        return stdout_text + '\n' + stderr_text;
    }
};

std::string trim_trailing_crlf(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    return s;
}

std::string narrow_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    if (w.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
    }
    const int wlen = static_cast<int>(w.size());
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen,
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    const int written = WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen,
                                            out.data(), n, nullptr, nullptr);
    if (written <= 0) return {};
    out.resize(static_cast<std::size_t>(written));
    return out;
}

std::string win32_message(DWORD code) {
    wchar_t* raw = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER |
                        FORMAT_MESSAGE_FROM_SYSTEM |
                        FORMAT_MESSAGE_IGNORE_INSERTS;

    const DWORD len = FormatMessageW(
        flags,
        nullptr,
        code,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<wchar_t*>(&raw),
        0,
        nullptr);

    if (len == 0 || raw == nullptr) {
        return std::format("Win32 error {}", code);
    }

    scoped_exit free_raw{[&] { LocalFree(raw); }};
    std::string msg = narrow_utf8(std::wstring_view{raw, static_cast<std::size_t>(len)});
    return std::format("Win32 error {}: {}", code, trim_trailing_crlf(std::move(msg)));
}

std::string win32_failure(std::string_view operation, DWORD code = GetLastError()) {
    return std::format("{} failed ({})", operation, win32_message(code));
}

// Lightweight COM RAII helpers — avoid <comdef.h> / _bstr_t so static CRT linkage
// (/MT) stays free of comsupp CRT mismatches.
class com_init_guard {
public:
    com_init_guard() noexcept {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (hr == S_OK || hr == S_FALSE) {
            should_uninit_ = true;
            ok_ = true;
        } else if (hr == RPC_E_CHANGED_MODE) {
            ok_ = true;
        }
    }

    ~com_init_guard() {
        if (should_uninit_) {
            CoUninitialize();
        }
    }

    com_init_guard(const com_init_guard&) = delete;
    com_init_guard& operator=(const com_init_guard&) = delete;

    [[nodiscard]] bool ok() const noexcept { return ok_; }

private:
    bool should_uninit_ = false;
    bool ok_ = false;
};

template <typename T>
class com_ptr {
public:
    com_ptr() noexcept = default;
    ~com_ptr() { reset(); }

    com_ptr(const com_ptr&) = delete;
    com_ptr& operator=(const com_ptr&) = delete;

    com_ptr(com_ptr&& other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    com_ptr& operator=(com_ptr&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    void reset() noexcept {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }

    [[nodiscard]] T** put() noexcept {
        reset();
        return &ptr_;
    }

    [[nodiscard]] void** put_void() noexcept {
        reset();
        return reinterpret_cast<void**>(&ptr_);
    }

    [[nodiscard]] T* get() const noexcept { return ptr_; }
    [[nodiscard]] T* operator->() const noexcept { return ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    T* ptr_ = nullptr;
};

class scoped_bstr {
public:
    scoped_bstr() noexcept = default;
    explicit scoped_bstr(const wchar_t* s) noexcept
        : bstr_(s ? SysAllocString(s) : nullptr) {}
    ~scoped_bstr() { reset(); }

    scoped_bstr(const scoped_bstr&) = delete;
    scoped_bstr& operator=(const scoped_bstr&) = delete;

    scoped_bstr(scoped_bstr&& other) noexcept : bstr_(std::exchange(other.bstr_, nullptr)) {}
    scoped_bstr& operator=(scoped_bstr&& other) noexcept {
        if (this != &other) {
            reset();
            bstr_ = std::exchange(other.bstr_, nullptr);
        }
        return *this;
    }

    void reset() noexcept {
        if (bstr_) {
            SysFreeString(bstr_);
            bstr_ = nullptr;
        }
    }

    [[nodiscard]] BSTR* put() noexcept {
        reset();
        return &bstr_;
    }

    [[nodiscard]] BSTR get() const noexcept { return bstr_; }

    [[nodiscard]] std::wstring_view view() const noexcept {
        if (!bstr_) return {};
        return {bstr_, static_cast<std::size_t>(SysStringLen(bstr_))};
    }

    [[nodiscard]] explicit operator bool() const noexcept { return bstr_ != nullptr; }

private:
    BSTR bstr_ = nullptr;
};

enum class com_query_status {
    found,
    not_found,
    failed,
};

struct com_query_result {
    com_query_status status = com_query_status::failed;
    std::wstring     xml;
};

com_query_result query_task_xml_com() {
    com_init_guard com_init;
    if (!com_init.ok()) {
        return {};
    }

    com_ptr<ITaskService> service;
    HRESULT hr = CoCreateInstance(
        CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_ITaskService, service.put_void());
    if (FAILED(hr) || !service) {
        return {};
    }

    VARIANT empty_var{};
    VariantInit(&empty_var);
    hr = service->Connect(empty_var, empty_var, empty_var, empty_var);
    if (FAILED(hr)) {
        return {};
    }

    scoped_bstr root_path{L"\\"};
    scoped_bstr task_name{TASK_NAME.data()};
    if (!root_path || !task_name) {
        return {};
    }

    com_ptr<ITaskFolder> root_folder;
    hr = service->GetFolder(root_path.get(), root_folder.put());
    if (FAILED(hr) || !root_folder) {
        return {};
    }

    com_ptr<IRegisteredTask> task;
    hr = root_folder->GetTask(task_name.get(), task.put());
    if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
        hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) {
        return {com_query_status::not_found, {}};
    }
    if (FAILED(hr) || !task) {
        return {};
    }

    scoped_bstr xml_bstr;
    hr = task->get_Xml(xml_bstr.put());
    if (FAILED(hr) || !xml_bstr) {
        return {};
    }

    return {com_query_status::found, std::wstring{xml_bstr.view()}};
}

bool delete_task_com() {
    com_init_guard com_init;
    if (!com_init.ok()) {
        return false;
    }

    com_ptr<ITaskService> service;
    HRESULT hr = CoCreateInstance(
        CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_ITaskService, service.put_void());
    if (FAILED(hr) || !service) {
        return false;
    }

    VARIANT empty_var{};
    VariantInit(&empty_var);
    hr = service->Connect(empty_var, empty_var, empty_var, empty_var);
    if (FAILED(hr)) {
        return false;
    }

    scoped_bstr root_path{L"\\"};
    scoped_bstr task_name{TASK_NAME.data()};
    if (!root_path || !task_name) {
        return false;
    }

    com_ptr<ITaskFolder> root_folder;
    hr = service->GetFolder(root_path.get(), root_folder.put());
    if (FAILED(hr) || !root_folder) {
        return false;
    }

    hr = root_folder->DeleteTask(task_name.get(), 0);
    return SUCCEEDED(hr) ||
           hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
           hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
}

std::string read_all(HANDLE h) {
    std::string out;
    std::array<char, 4096> chunk{};

    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, chunk.data(), static_cast<DWORD>(chunk.size()), &got, nullptr)) {
            break;
        }
        if (got == 0) {
            break;
        }
        out.append(chunk.data(), got);
    }

    return out;
}

// Quote one argument according to the parsing rules used by CommandLineToArgvW
// and the Microsoft C/C++ runtime. This is intentionally argument-level quoting;
// callers still decide which logical arguments should be grouped together.
std::wstring quote_win_arg(std::wstring_view arg) {
    if (arg.empty()) {
        return L"\"\"";
    }

    const bool needs_quotes = arg.find_first_of(L" \t\n\v\"") != std::wstring_view::npos;
    if (!needs_quotes) {
        return std::wstring{arg};
    }

    std::wstring out;
    out.reserve(arg.size() + 2);
    out.push_back(L'"');

    std::size_t backslashes = 0;
    for (const wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }

        if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(ch);
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
        }

        backslashes = 0;
    }

    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring make_command_line(const fs::path& executable,
                               std::initializer_list<std::wstring_view> args) {
    std::wstring cmdline = quote_win_arg(executable.native());

    for (const std::wstring_view arg : args) {
        cmdline.push_back(L' ');
        cmdline += quote_win_arg(arg);
    }

    return cmdline;
}

fs::path system32_directory() {
    std::array<wchar_t, MAX_PATH> buf{};
    const UINT len = GetSystemDirectoryW(buf.data(), static_cast<UINT>(buf.size()));

    if (len == 0 || len >= buf.size()) {
        return {};
    }

    return fs::path{std::wstring{buf.data(), len}};
}

fs::path schtasks_path() {
    const fs::path system32 = system32_directory();
    if (system32.empty()) {
        return L"schtasks.exe";
    }
    return system32 / L"schtasks.exe";
}

schtasks_result run_schtasks(std::initializer_list<std::wstring_view> args) {
    schtasks_result result;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength        = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE out_read_raw  = nullptr;
    HANDLE out_write_raw = nullptr;
    HANDLE err_read_raw  = nullptr;
    HANDLE err_write_raw = nullptr;

    if (!CreatePipe(&out_read_raw, &out_write_raw, &sa, 0)) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("CreatePipe(stdout)", result.win32_error);
        return result;
    }
    unique_handle out_read{out_read_raw};
    unique_handle out_write{out_write_raw};

    if (!CreatePipe(&err_read_raw, &err_write_raw, &sa, 0)) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("CreatePipe(stderr)", result.win32_error);
        return result;
    }
    unique_handle err_read{err_read_raw};
    unique_handle err_write{err_write_raw};

    // Only the pipe write ends should be inherited by schtasks.exe. If the child
    // inherits a read end, the parent can block forever waiting for EOF.
    if (!SetHandleInformation(out_read.get(), HANDLE_FLAG_INHERIT, 0)) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("SetHandleInformation(stdout read)", result.win32_error);
        return result;
    }

    if (!SetHandleInformation(err_read.get(), HANDLE_FLAG_INHERIT, 0)) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("SetHandleInformation(stderr read)", result.win32_error);
        return result;
    }

    STARTUPINFOW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_USESTDHANDLES;
    si.hStdOutput = out_write.get();
    si.hStdError  = err_write.get();
    si.hStdInput  = nullptr;

    PROCESS_INFORMATION pi{};

    const fs::path schtasks = schtasks_path();
    std::wstring cmdline = make_command_line(schtasks, args);

    const wchar_t* app_name = schtasks.is_absolute() ? schtasks.c_str() : nullptr;

    const BOOL created = CreateProcessW(
        /*lpApplicationName=*/    app_name,
        /*lpCommandLine=*/        cmdline.data(),
        /*lpProcessAttributes=*/  nullptr,
        /*lpThreadAttributes=*/   nullptr,
        /*bInheritHandles=*/      TRUE,
        /*dwCreationFlags=*/      CREATE_NO_WINDOW,
        /*lpEnvironment=*/        nullptr,
        /*lpCurrentDirectory=*/   nullptr,
        /*lpStartupInfo=*/        &si,
        /*lpProcessInformation=*/ &pi);

    if (!created) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("CreateProcessW(schtasks.exe)", result.win32_error);
        return result;
    }

    unique_handle process{pi.hProcess};
    unique_handle thread{pi.hThread};

    // The parent must close its write handles before waiting for reader EOF.
    out_write.reset();
    err_write.reset();

    std::string stdout_text;
    std::string stderr_text;

    std::jthread stdout_reader{[&] {
        stdout_text = read_all(out_read.get());
    }};
    std::jthread stderr_reader{[&] {
        stderr_text = read_all(err_read.get());
    }};

    const DWORD wait_result = WaitForSingleObject(process.get(), INFINITE);
    if (wait_result == WAIT_FAILED) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("WaitForSingleObject(schtasks.exe)", result.win32_error);
    } else if (!GetExitCodeProcess(process.get(), &result.exit_code)) {
        result.win32_error = GetLastError();
        result.stderr_text = win32_failure("GetExitCodeProcess(schtasks.exe)", result.win32_error);
    }

    stdout_reader.join();
    stderr_reader.join();

    const unsigned int oem_cp = static_cast<unsigned int>(GetOEMCP());
    if (!stdout_text.empty() && stdout_text.find('\0') == std::string::npos) {
        stdout_text = ensure_utf8(stdout_text, oem_cp);
    }
    if (!stderr_text.empty() && stderr_text.find('\0') == std::string::npos) {
        stderr_text = ensure_utf8(stderr_text, oem_cp);
    }

    result.stdout_text = std::move(stdout_text);
    if (!stderr_text.empty()) {
        if (!result.stderr_text.empty()) result.stderr_text += '\n';
        result.stderr_text += std::move(stderr_text);
    }

    return result;
}

std::string ascii_to_utf16le_bytes(std::string_view text) {
    std::string out;
    out.reserve(text.size() * 2);

    for (const char ch : text) {
        out.push_back(ch);
        out.push_back('\0');
    }

    return out;
}

bool contains_ascii_or_utf16le(std::string_view bytes, std::string_view needle) {
    if (bytes.contains(needle)) {
        return true;
    }

    const std::string wide_needle = ascii_to_utf16le_bytes(needle);
    return bytes.contains(wide_needle);
}

bool output_contains_minimized_flag(const schtasks_result& result) {
    return contains_ascii_or_utf16le(result.stdout_text, MINIMIZED_FLAG) ||
           contains_ascii_or_utf16le(result.stderr_text, MINIMIZED_FLAG);
}

bool output_indicates_task_not_found(const schtasks_result& result) {
    const std::string output = result.output_text();

    return contains_ascii_or_utf16le(output, "cannot find") ||
           contains_ascii_or_utf16le(output, "does not exist") ||
           contains_ascii_or_utf16le(output, "The system cannot find") ||
           contains_ascii_or_utf16le(output, "The specified task name") ||
           output.contains("找不到") ||
           output.contains("不存在");
}

std::string schtasks_failure_message(std::string_view operation, const schtasks_result& result) {
    std::string detail = trim_trailing_crlf(result.output_text());
    if (detail.empty() && !result.launched()) {
        detail = win32_message(result.win32_error);
    }
    if (detail.empty()) {
        detail = std::format("exit_code={}", result.exit_code);
    }

    return std::format("{} failed: {}", operation, detail);
}

std::wstring make_task_action(bool start_minimized) {
    const fs::path exe = exe_path();
    if (exe.empty()) {
        throw api_exception{api_error::internal, "GetModuleFileNameW failed"};
    }

    const fs::path config = exe_relative(L"proxyclaw.json");

    std::wstring action = quote_win_arg(exe.native()) +
                          L" --config " +
                          quote_win_arg(config.native());

    if (start_minimized) {
        action += L" --minimized";
    }

    return action;
}

// schtasks /XML output decoded to UTF-16. The XML is UTF-16LE when written
// to a pipe on current Windows; older builds / non-UTF-16 streams are already
// normalized to UTF-8 in run_schtasks().
std::wstring decode_schtasks_xml(std::string_view bytes) {
    if (bytes.size() >= 2 && bytes.find('\0') != std::string_view::npos) {
        std::size_t off = 0;
        if (static_cast<unsigned char>(bytes[0]) == 0xFF &&
            static_cast<unsigned char>(bytes[1]) == 0xFE) off = 2;
        std::wstring out((bytes.size() - off) / 2, L'\0');
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<wchar_t>(static_cast<unsigned char>(bytes[off + 2 * i]) |
                                          (static_cast<unsigned char>(bytes[off + 2 * i + 1]) << 8));
        }
        return out;
    }
    if (bytes.empty() || bytes.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
    }
    const int bytes_len = static_cast<int>(bytes.size());
    const int n = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), bytes_len, nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    const int written = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), bytes_len, out.data(), n);
    if (written <= 0) return {};
    out.resize(static_cast<std::size_t>(written));
    return out;
}

std::wstring xml_unescape(std::wstring s) {
    static constexpr std::pair<std::wstring_view, wchar_t> entities[] = {
        {L"&quot;", L'"'}, {L"&apos;", L'\''}, {L"&lt;", L'<'}, {L"&gt;", L'>'}, {L"&amp;", L'&'},
    };
    for (const auto& [from, to] : entities) {
        for (std::size_t pos = 0; (pos = s.find(from, pos)) != std::wstring::npos; ++pos) {
            s.replace(pos, from.size(), 1, to);
        }
    }
    return s;
}

// The executable the registered task launches (<Exec><Command>), unquoted.
fs::path task_command_from_xml_text(std::wstring_view xml) {
    constexpr std::wstring_view open = L"<Command>";
    constexpr std::wstring_view close = L"</Command>";
    const auto b = xml.find(open);
    if (b == std::wstring_view::npos) return {};
    const auto e = xml.find(close, b + open.size());
    if (e == std::wstring_view::npos) return {};
    std::wstring cmd = xml_unescape(std::wstring{xml.substr(b + open.size(), e - b - open.size())});
    while (!cmd.empty() && (cmd.front() == L' ' || cmd.front() == L'"')) cmd.erase(cmd.begin());
    while (!cmd.empty() && (cmd.back() == L' ' || cmd.back() == L'"')) cmd.pop_back();
    return fs::path{cmd};
}

fs::path task_command_from_xml(std::string_view raw) {
    return task_command_from_xml_text(decode_schtasks_xml(raw));
}

bool same_file_path(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    if (fs::equivalent(a, b, ec)) return true;
    return _wcsicmp(a.lexically_normal().c_str(), b.lexically_normal().c_str()) == 0;
}

} // namespace

std::optional<std::string> autostart_service::location_issue(const fs::path& exe_dir) {
    if (auto bad = path_trust::check_install_dir(exe_dir)) {
        return std::format("{} can be modified by non-administrators: {}",
                           narrow_utf8(bad->path.native()), bad->reason);
    }
    return std::nullopt;
}

autostart_state autostart_service::query() {
    autostart_state state;

    const fs::path exe = exe_path();
    if (auto issue = location_issue(exe.empty() ? exe_directory() : exe.parent_path())) {
        state.location_trusted = false;
        state.location_issue   = std::move(*issue);
    } else {
        state.location_trusted = true;
    }

    fs::path task_exe;
    const com_query_result com_res = query_task_xml_com();
    if (com_res.status == com_query_status::not_found) {
        return state;
    }

    if (com_res.status == com_query_status::found) {
        state.enabled         = true;
        state.start_minimized = com_res.xml.contains(L"--minimized");
        task_exe              = task_command_from_xml_text(com_res.xml);
    } else {
        const schtasks_result result = run_schtasks({L"/Query", L"/TN", TASK_NAME, L"/XML"});
        if (!result.succeeded()) {
            if (!output_indicates_task_not_found(result)) {
                PC_LOG_INFO("autostart: {}",
                            schtasks_failure_message("schtasks /Query", result));
            }
            return state;
        }

        state.enabled         = true;
        state.start_minimized = output_contains_minimized_flag(result);
        task_exe              = task_command_from_xml(result.stdout_text);
    }

    // An existing task (e.g. registered by an older version, or before the
    // folder was moved) may launch an exe from a location that is no longer
    // safe. Report it; the UI offers to turn autostart off.
    state.task_command = narrow_utf8(task_exe.native());
    if (task_exe.empty()) {
        state.task_trusted = false;
        state.task_issue   = "the registered task's command could not be read";
    } else {
        state.task_matches_exe = !exe.empty() && same_file_path(task_exe, exe);
        if (state.task_matches_exe) {
            state.task_trusted = state.location_trusted;
            state.task_issue   = state.location_issue;
        } else if (auto issue = location_issue(task_exe.parent_path())) {
            state.task_trusted = false;
            state.task_issue   = std::move(*issue);
        }
    }
    return state;
}

void autostart_service::set(bool enabled, bool start_minimized) {
    if (!enabled) {
        if (!delete_task_com()) {
            const schtasks_result result = run_schtasks({L"/Delete", L"/TN", TASK_NAME, L"/F"});

            if (!result.succeeded() && !output_indicates_task_not_found(result)) {
                throw api_exception{api_error::io_error,
                                    schtasks_failure_message("schtasks /Delete", result)};
            }
        }

        PC_LOG_INFO("autostart: ProxyClawAutoStart task removed");
        return;
    }

    // Never register an elevated logon task for an exe that an unelevated
    // process could replace (or whose DLLs / UI files it could replace).
    if (const fs::path exe = exe_path(); exe.empty()) {
        throw api_exception{api_error::internal, "GetModuleFileNameW failed"};
    } else if (auto issue = location_issue(exe.parent_path())) {
        PC_LOG_WARN("autostart: refusing to enable: {}", *issue);
        throw api_exception{
            api_error::conflict,
            std::format("Autostart runs ProxyClaw elevated without a UAC prompt, so it is only "
                        "allowed from a folder that only administrators can modify (for example "
                        "under C:\\Program Files). {}", *issue),
            nlohmann::json{
                {"code",   "unsafe_install_location"},
                {"path",   narrow_utf8(exe.parent_path().native())},
                {"reason", *issue},
            }};
    }

    const std::wstring task_action = make_task_action(start_minimized);

    const schtasks_result result = run_schtasks({
        L"/Create",
        L"/TN", TASK_NAME,
        L"/TR", task_action,
        L"/SC", L"ONLOGON",
        L"/RL", L"HIGHEST",
        L"/F",
    });

    if (!result.succeeded()) {
        throw api_exception{api_error::io_error,
                            schtasks_failure_message("schtasks /Create", result)};
    }

    PC_LOG_INFO("autostart: ProxyClawAutoStart task created (start_minimized={})",
                start_minimized);
}

} // namespace clew
