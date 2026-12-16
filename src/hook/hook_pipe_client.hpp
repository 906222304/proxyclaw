#pragma once

// Named-pipe transaction helper shared by the Hook DLL and pipe tests.
// Keeps hook_protocol.hpp <cstdint>-only while handling ERROR_PIPE_BUSY bursts
// with bounded WaitNamedPipeW retries instead of dropping immediately when
// concurrent callers race on a newly freed pipe instance.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

namespace clew::hook {

inline bool call_pipe_with_retry(const wchar_t* pipe_name,
                                 void* req,
                                 DWORD req_bytes,
                                 void* rep,
                                 DWORD rep_bytes,
                                 DWORD timeout_ms) noexcept {
    if (!pipe_name || !req || !rep || req_bytes == 0 || rep_bytes == 0) {
        return false;
    }
    const DWORD saved_err = GetLastError();
    struct last_error_guard {
        DWORD err;
        ~last_error_guard() noexcept { SetLastError(err); }
    } restore{saved_err};

    const ULONGLONG start = GetTickCount64();
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        const ULONGLONG elapsed = now - start;
        if (elapsed >= timeout_ms) {
            break;
        }
        const DWORD remaining = static_cast<DWORD>(static_cast<ULONGLONG>(timeout_ms) - elapsed);
        DWORD got = 0;
        if (CallNamedPipeW(pipe_name, req, req_bytes, rep, rep_bytes, &got, remaining)) {
            return got == rep_bytes;
        }
        if (GetLastError() != ERROR_PIPE_BUSY) {
            break;
        }
        const ULONGLONG after_call = GetTickCount64();
        const ULONGLONG after_elapsed = after_call - start;
        if (after_elapsed >= timeout_ms) {
            break;
        }
        const DWORD wait_rem = static_cast<DWORD>(static_cast<ULONGLONG>(timeout_ms) - after_elapsed);
        const DWORD wait_ms = wait_rem < 50u ? wait_rem : 50u;
        WaitNamedPipeW(pipe_name, wait_ms);
        if (GetTickCount64() == after_call) {
            Sleep(1);
        }
    }
    return false;
}

} // namespace clew::hook
