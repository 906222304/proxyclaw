#pragma once

// Quill-free UTF-8 validation, normalization, and log-printability helpers.
// Safe to include from targets that replace core/log.hpp with test fakes.

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WINSOCKAPI_
#include <winsock2.h>
#endif
#include <windows.h>
#endif

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace clew {

namespace utf8_detail {

[[nodiscard]] inline std::size_t utf8_sequence_length(std::string_view s, std::size_t pos) noexcept {
    if (pos >= s.size()) return 0;

    const auto b0 = static_cast<std::uint8_t>(s[pos]);
    if (b0 <= 0x7Fu) {
        return 1;
    }

    const std::size_t remaining = s.size() - pos;
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (remaining < 2) return 0;
        const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
        return (b1 >= 0x80u && b1 <= 0xBFu) ? 2 : 0;
    }

    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (remaining < 3) return 0;
        const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
        const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
        if (b2 < 0x80u || b2 > 0xBFu) return 0;
        if (b0 == 0xE0u) {
            return (b1 >= 0xA0u && b1 <= 0xBFu) ? 3 : 0; // reject overlong < U+0800
        }
        if (b0 == 0xEDu) {
            return (b1 >= 0x80u && b1 <= 0x9Fu) ? 3 : 0; // reject UTF-16 surrogates U+D800..U+DFFF
        }
        return (b1 >= 0x80u && b1 <= 0xBFu) ? 3 : 0;
    }

    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (remaining < 4) return 0;
        const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
        const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
        const auto b3 = static_cast<std::uint8_t>(s[pos + 3]);
        if (b2 < 0x80u || b2 > 0xBFu || b3 < 0x80u || b3 > 0xBFu) return 0;
        if (b0 == 0xF0u) {
            return (b1 >= 0x90u && b1 <= 0xBFu) ? 4 : 0; // reject overlong < U+10000
        }
        if (b0 == 0xF4u) {
            return (b1 >= 0x80u && b1 <= 0x8Fu) ? 4 : 0; // reject > U+10FFFF
        }
        return (b1 >= 0x80u && b1 <= 0xBFu) ? 4 : 0;
    }

    return 0;
}

[[nodiscard]] inline std::string sanitize_utf8_replace(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        const std::size_t len = utf8_sequence_length(s, i);
        if (len > 0) {
            out.append(s.substr(i, len));
            i += len;
        } else {
            out.append("\xEF\xBF\xBD", 3);
            ++i;
        }
    }
    return out;
}

#ifdef _WIN32
[[nodiscard]] inline bool try_codepage_to_utf8(std::string_view s,
                                                unsigned int codepage,
                                                unsigned long mb_flags,
                                                std::string& out) {
    if (s.empty()) {
        out.clear();
        return true;
    }
    if (s.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return false;
    }
    const int src_len = static_cast<int>(s.size());
    const int wlen = MultiByteToWideChar(
        static_cast<UINT>(codepage), static_cast<DWORD>(mb_flags),
        s.data(), src_len, nullptr, 0);
    if (wlen <= 0) {
        return false;
    }

    std::wstring wide(static_cast<std::size_t>(wlen), L'\0');
    if (MultiByteToWideChar(
            static_cast<UINT>(codepage), static_cast<DWORD>(mb_flags),
            s.data(), src_len, wide.data(), wlen) != wlen) {
        return false;
    }

    const int ulen = WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), wlen, nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) {
        return false;
    }

    std::string utf8(static_cast<std::size_t>(ulen), '\0');
    if (WideCharToMultiByte(
            CP_UTF8, 0, wide.data(), wlen, utf8.data(), ulen, nullptr, nullptr) != ulen) {
        return false;
    }

    out = std::move(utf8);
    return true;
}
#endif

} // namespace utf8_detail

[[nodiscard]] inline bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    while (i < s.size()) {
        const std::size_t len = utf8_detail::utf8_sequence_length(s, i);
        if (len == 0) {
            return false;
        }
        i += len;
    }
    return true;
}

[[nodiscard]] constexpr bool is_log_printable_byte(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return (u >= 0x20u && u != 0x7Fu) || u == '\n' || u == '\t';
}

[[nodiscard]] inline std::string ensure_utf8(std::string_view s, unsigned int fallback_codepage = 0) {
    if (is_valid_utf8(s)) {
        return std::string(s);
    }
#ifdef _WIN32
    std::string out;
    const unsigned int primary_cp =
        (fallback_codepage != 0) ? fallback_codepage : static_cast<unsigned int>(CP_ACP);
    if (utf8_detail::try_codepage_to_utf8(s, primary_cp, MB_ERR_INVALID_CHARS, out)) {
        return is_valid_utf8(out) ? out : utf8_detail::sanitize_utf8_replace(out);
    }

    const unsigned int oem_cp = static_cast<unsigned int>(GetOEMCP());
    if (oem_cp != 0 && oem_cp != primary_cp &&
        utf8_detail::try_codepage_to_utf8(s, oem_cp, MB_ERR_INVALID_CHARS, out)) {
        return is_valid_utf8(out) ? out : utf8_detail::sanitize_utf8_replace(out);
    }

    if (utf8_detail::try_codepage_to_utf8(s, static_cast<unsigned int>(CP_ACP), 0, out)) {
        return is_valid_utf8(out) ? out : utf8_detail::sanitize_utf8_replace(out);
    }
#else
    (void)fallback_codepage;
#endif
    return utf8_detail::sanitize_utf8_replace(s);
}

[[nodiscard]] inline std::string error_code_message_utf8(const std::error_code& ec) {
    std::string msg = ensure_utf8(ec.message());
    while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n')) {
        msg.pop_back();
    }
    return msg;
}

} // namespace clew
