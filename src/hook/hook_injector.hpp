#pragma once

// Hook mode: load proxyclaw_hook64.dll (or proxyclaw_hook32.dll for WOW64
// processes) into a running process via CreateRemoteThread + LoadLibraryW.
// New children of an injected process are handled inside the DLL instead,
// before their first instruction runs.
//
// Processes that cannot take the DLL are skipped rather than attempted:
//   - 32-bit (WOW64) processes when proxyclaw_hook32.dll is unavailable;
//   - AppContainer or below-medium integrity: they could not open the
//     control pipe's DLL file or would be killed by their own sandbox;
//   - Microsoft/Store-signed-only mitigation: the loader would refuse it.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#ifdef _WIN64
#include <psapi.h>
#endif

#include <algorithm>
#include <cstdint>
#include <cwchar>
#include <string>
#include <string_view>
#include <vector>

#include "hook/hook_status.hpp"
#ifdef _WIN64
#include "hook/pe32_export.hpp"
#endif

namespace clew::hook {

enum class inject_result {
    ok,
    exited,          // process already exited before or during injection
    open_failed,     // protected or access denied
    wow64,           // 32-bit process (when proxyclaw_hook32.dll unavailable)
    restricted,      // AppContainer / restricted token / low integrity / DLL ACL
    signed_only,     // binary signature mitigation
    system_host,     // trusted Windows console host (System32\conhost.exe)
    failed,          // remote LoadLibraryW failed or timed out
};

inline const char* inject_result_name(inject_result r) {
    switch (r) {
    case inject_result::ok:          return "ok";
    case inject_result::exited:      return "exited";
    case inject_result::open_failed: return "open_failed";
    case inject_result::wow64:       return "wow64";
    case inject_result::restricted:  return "restricted";
    case inject_result::signed_only: return "signed_only";
    case inject_result::system_host: return "system_host";
    case inject_result::failed:      return "failed";
    }
    return "?";
}

// SeDebugPrivilege lets an elevated ProxyClaw open other users' and service
// processes. Best effort.
inline void enable_debug_privilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(token);
}

inline bool is_trusted_system_console_host_path(std::wstring_view full_path,
                                                std::wstring_view sys32_dir,
                                                std::wstring_view syswow64_dir = {}) noexcept {
    auto matches_dir = [full_path](std::wstring_view dir) noexcept -> bool {
        while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/')) {
            dir.remove_suffix(1);
        }
        if (dir.empty()) return false;
        constexpr std::wstring_view kExe = L"conhost.exe";
        if (full_path.size() != dir.size() + 1 + kExe.size()) return false;
        const wchar_t sep = full_path[dir.size()];
        if (sep != L'\\' && sep != L'/') return false;
        if (_wcsnicmp(full_path.data(), dir.data(), dir.size()) != 0) return false;
        return _wcsnicmp(full_path.data() + dir.size() + 1, kExe.data(), kExe.size()) == 0;
    };
    return matches_dir(sys32_dir) || (!syswow64_dir.empty() && matches_dir(syswow64_dir));
}

inline bool process_is_system_console_host(HANDLE process) noexcept {
    if (!process || process == INVALID_HANDLE_VALUE) return false;
    wchar_t path_buf[1024]{};
    DWORD path_len = static_cast<DWORD>(sizeof(path_buf) / sizeof(path_buf[0]));
    if (!QueryFullProcessImageNameW(process, 0, path_buf, &path_len) || path_len == 0) {
        return false;
    }

    wchar_t sys32_buf[MAX_PATH]{};
    constexpr UINT kSysCap = static_cast<UINT>(sizeof(sys32_buf) / sizeof(sys32_buf[0]));
    const UINT sys32_len = GetSystemDirectoryW(sys32_buf, kSysCap);
    if (sys32_len == 0 || sys32_len >= kSysCap) return false;

    wchar_t wow64_buf[MAX_PATH]{};
    const UINT wow64_len = GetSystemWow64DirectoryW(wow64_buf, kSysCap);
    const std::wstring_view syswow64 =
        (wow64_len > 0 && wow64_len < kSysCap)
            ? std::wstring_view(wow64_buf, static_cast<std::size_t>(wow64_len))
            : std::wstring_view{};

    return is_trusted_system_console_host_path(
        std::wstring_view(path_buf, static_cast<std::size_t>(path_len)),
        std::wstring_view(sys32_buf, static_cast<std::size_t>(sys32_len)),
        syswow64);
}

// AppContainer, restricted token, or integrity below medium.
inline bool process_is_restricted(HANDLE process) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return false;
    bool restricted = false;
    DWORD is_app_container = 0, len = 0;
    if (GetTokenInformation(token, TokenIsAppContainer, &is_app_container, sizeof(is_app_container), &len) &&
        is_app_container) restricted = true;
    if (!restricted && IsTokenRestricted(token) != FALSE) {
        restricted = true;
    }
    alignas(8) unsigned char buf[64]{};
    if (!restricted && GetTokenInformation(token, TokenIntegrityLevel, buf, sizeof(buf), &len)) {
        const auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buf);
        const DWORD count = *GetSidSubAuthorityCount(label->Label.Sid);
        const DWORD level = count ? *GetSidSubAuthority(label->Label.Sid, count - 1) : 0;
        if (level < SECURITY_MANDATORY_MEDIUM_RID) restricted = true;
    }
    CloseHandle(token);
    return restricted;
}

inline bool process_requires_signed_images(HANDLE process) {
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sig{};
    if (!GetProcessMitigationPolicy(process, ProcessSignaturePolicy, &sig, sizeof(sig))) return false;
    return sig.MicrosoftSignedOnly || sig.StoreSignedOnly;
}

inline bool process_is_wow64(HANDLE process) {
    USHORT machine = IMAGE_FILE_MACHINE_UNKNOWN, native = 0;
    if (IsWow64Process2(process, &machine, &native)) return machine != IMAGE_FILE_MACHINE_UNKNOWN;
    BOOL wow = FALSE;
    return IsWow64Process(process, &wow) && wow;
}

#ifdef _WIN64

// Pre-check whether `process`'s token has FILE_READ_DATA | FILE_EXECUTE on
// `dll_path` so restricted/sandboxed tokens pointing at a private directory
// (e.g. Desktop) are classified as `restricted` instead of failing LoadLibraryW.
// Fails open on any metadata/token API error.
inline bool process_can_access_dll(HANDLE process, const std::wstring& dll_path) noexcept {
    if (!process || process == INVALID_HANDLE_VALUE || dll_path.empty()) return true;
    try {
        constexpr SECURITY_INFORMATION sec_info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        DWORD needed = 0;
        if (GetFileSecurityW(dll_path.c_str(), sec_info, nullptr, 0, &needed) ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
            return true;
        }
        std::vector<BYTE> sd_buf(needed);
        if (!GetFileSecurityW(dll_path.c_str(), sec_info, sd_buf.data(), needed, &needed)) {
            return true;
        }

        struct handle_closer {
            HANDLE h{nullptr};
            ~handle_closer() noexcept { if (h) CloseHandle(h); }
        };
        HANDLE raw_tok = nullptr;
        if (!OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &raw_tok)) {
            return true;
        }
        handle_closer tok{raw_tok};

        HANDLE raw_imp = nullptr;
        if (!DuplicateToken(tok.h, SecurityImpersonation, &raw_imp)) {
            return true;
        }
        handle_closer imp{raw_imp};

        DWORD desired = FILE_READ_DATA | FILE_EXECUTE;
        GENERIC_MAPPING mapping{
            FILE_GENERIC_READ,
            FILE_GENERIC_WRITE,
            FILE_GENERIC_EXECUTE,
            FILE_ALL_ACCESS,
        };
        MapGenericMask(&desired, &mapping);

        alignas(PRIVILEGE_SET) unsigned char priv_buf[512]{};
        DWORD priv_len = static_cast<DWORD>(sizeof(priv_buf));
        DWORD granted = 0;
        BOOL access_status = FALSE;
        if (!AccessCheck(sd_buf.data(), imp.h, desired, &mapping,
                         reinterpret_cast<PPRIVILEGE_SET>(priv_buf), &priv_len,
                         &granted, &access_status)) {
            return true;
        }
        return access_status != FALSE;
    } catch (...) {
        return true;
    }
}

// Resolve 32-bit SysWOW64\kernel32.dll!LoadLibraryW inside a WOW64 target via
// K32EnumProcessModulesEx(LIST_MODULES_32BIT) + ReadProcessMemory PE32 export
// lookup. Zero shellcode, zero disk reads.
inline LPTHREAD_START_ROUTINE find_wow64_loadlibraryw(HANDLE process) {
    std::vector<HMODULE> mods(256);
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD needed = 0;
        if (!K32EnumProcessModulesEx(process, mods.data(),
                                     static_cast<DWORD>(mods.size() * sizeof(HMODULE)),
                                     &needed, LIST_MODULES_32BIT)) {
            Sleep(50);
            continue;
        }
        const std::size_t count = needed / sizeof(HMODULE);
        if (count > mods.size()) {
            mods.resize(count);
            if (!K32EnumProcessModulesEx(process, mods.data(),
                                         static_cast<DWORD>(mods.size() * sizeof(HMODULE)),
                                         &needed, LIST_MODULES_32BIT)) {
                Sleep(50);
                continue;
            }
        }
        const std::size_t actual = (std::min)(mods.size(), static_cast<std::size_t>(needed / sizeof(HMODULE)));
        for (std::size_t i = 0; i < actual; ++i) {
            wchar_t base_name[MAX_PATH] = {};
            if (!K32GetModuleBaseNameW(process, mods[i], base_name,
                                       static_cast<DWORD>(sizeof(base_name) / sizeof(base_name[0])))) {
                continue;
            }
            if (_wcsicmp(base_name, L"kernel32.dll") != 0) continue;

            const auto base = reinterpret_cast<std::uintptr_t>(mods[i]);
            if (base == 0 || base > 0xFFFFFFFFULL) continue;
            auto read_at = [process, base](uint32_t rva, void* dst, std::size_t len) -> bool {
                SIZE_T got = 0;
                return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + rva),
                                         dst, len, &got) != FALSE && got == len;
            };
            if (const auto rva = pe32::find_export_rva(read_at, "LoadLibraryW")) {
                return reinterpret_cast<LPTHREAD_START_ROUTINE>(base + *rva);
            }
            return nullptr;
        }
        // Newly spawned WOW64 process may not have mapped SysWOW64\kernel32.dll yet.
        Sleep(50);
    }
    return nullptr;
}

inline bool process_has_exited(HANDLE process) noexcept {
    DWORD exit_code = STILL_ACTIVE;
    return GetExitCodeProcess(process, &exit_code) && exit_code != STILL_ACTIVE;
}

inline inject_result inject_into(DWORD pid, const std::wstring& dll64_path,
                                 const std::wstring& dll32_path = {},
                                 DWORD* out_win32_error = nullptr) {
    if (out_win32_error) *out_win32_error = 0;
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                 PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
    if (!process) {
        const DWORD err = GetLastError();
        if (is_exited_open_process_error(err)) return inject_result::exited;
        if (out_win32_error) *out_win32_error = err;
        return inject_result::open_failed;
    }
    DWORD fail_err = 0;
    inject_result result = inject_result::failed;
    do {
        if (process_has_exited(process))             { result = inject_result::exited; break; }
        if (process_is_system_console_host(process)) { result = inject_result::system_host; break; }
        if (process_is_restricted(process))          { result = inject_result::restricted; break; }
        if (process_requires_signed_images(process)) { result = inject_result::signed_only; break; }

        const bool is_wow64 = process_is_wow64(process);
        if (is_wow64 && dll32_path.empty())          { result = inject_result::wow64; break; }

        const std::wstring& dll_path = is_wow64 ? dll32_path : dll64_path;
        if (!process_can_access_dll(process, dll_path)) { result = inject_result::restricted; break; }

        LPTHREAD_START_ROUTINE load = nullptr;
        if (is_wow64) {
            load = find_wow64_loadlibraryw(process);
            if (!load) fail_err = GetLastError();
        } else {
            // kernel32 sits at the same address in every x64 process of this boot.
            load = reinterpret_cast<LPTHREAD_START_ROUTINE>(
                GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
            if (!load) fail_err = GetLastError();
        }
        if (!load) break;

        const SIZE_T bytes = (dll_path.size() + 1) * sizeof(wchar_t);
        void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remote) {
            fail_err = GetLastError();
            break;
        }
        if (is_wow64 && reinterpret_cast<std::uintptr_t>(remote) > 0xFFFFFFFFULL) {
            fail_err = ERROR_NOT_SUPPORTED;
            VirtualFreeEx(process, remote, 0, MEM_RELEASE);
            break;
        }
        if (WriteProcessMemory(process, remote, dll_path.c_str(), bytes, nullptr)) {
            HANDLE thread = CreateRemoteThread(process, nullptr, 0, load, remote, 0, nullptr);
            if (thread) {
                const DWORD wait_rc = WaitForSingleObject(thread, 5000);
                if (wait_rc == WAIT_OBJECT_0) {
                    DWORD code = 0;
                    SetLastError(0);
                    // The low 32 bits of the HMODULE: non-zero means it loaded.
                    if (GetExitCodeThread(thread, &code) && code != 0) {
                        result = inject_result::ok;
                    } else {
                        fail_err = GetLastError();
                    }
                    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
                } else {
                    fail_err = (wait_rc == WAIT_FAILED) ? GetLastError() : WAIT_TIMEOUT;
                }
                // On timeout the remote buffer is left alone: the loader may
                // still be reading it.
                CloseHandle(thread);
            } else {
                fail_err = GetLastError();
                VirtualFreeEx(process, remote, 0, MEM_RELEASE);
            }
        } else {
            fail_err = GetLastError();
            VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        }
    } while (false);
    if (result == inject_result::failed && process_has_exited(process)) {
        result = inject_result::exited;
    }
    if (result == inject_result::failed && out_win32_error) {
        *out_win32_error = fail_err;
    }
    CloseHandle(process);
    return result;
}

#endif // _WIN64

} // namespace clew::hook
