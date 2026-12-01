#pragma once

// Wire format between proxyclaw.exe and the injected proxyclaw_hook64.dll
// (interception.mode = "hook"). One request, one reply, one message-mode
// named-pipe transaction (CallNamedPipeW on the DLL side), so a dead or
// restarted host costs the application one failed open and nothing else.
//
// The host never trusts the PID in a request: the CONNECT owner is the
// pipe client (GetNamedPipeClientProcessId). `child_pid` is only a question
// ("should this new process get the DLL?"), answered from the rules.
//
// Shared by both binaries: keep it free of C++ library and Windows headers
// beyond <cstdint>, and bump kVersion on any layout change.

#include <cstdint>

namespace clew::hook {

inline constexpr uint32_t kMagic   = 0x4B4F4850u;   // "PHOK"
inline constexpr uint32_t kVersion = 1;
inline constexpr wchar_t  kPipeName[]    = L"\\\\.\\pipe\\proxyclaw-hook-v1";
inline constexpr wchar_t  kDnsPipeName[] = L"\\\\.\\pipe\\proxyclaw-hook-dns-v1";
// Next to proxyclaw.exe: 64-bit DLL for x64 processes, 32-bit DLL for WOW64.
inline constexpr wchar_t  kDllName64[] = L"proxyclaw_hook64.dll";
inline constexpr wchar_t  kDllName32[] = L"proxyclaw_hook32.dll";
#ifdef _WIN64
inline constexpr wchar_t  kDllName[]   = L"proxyclaw_hook64.dll";
#else
inline constexpr wchar_t  kDllName[]   = L"proxyclaw_hook32.dll";
#endif

inline constexpr uint32_t kMaxDnsHostLen = 255;   // max DNS wire name + optional trailing dot
inline constexpr uint32_t kMaxDnsV4Addrs = 16;
inline constexpr uint32_t kMaxDnsV6Addrs = 16;

// Bit flags in dns_request::flags.
inline constexpr uint32_t kDnsWantV4 = 1u << 0;
inline constexpr uint32_t kDnsWantV6 = 1u << 1;

enum class msg_type : uint32_t {
    connect      = 1,   // a TCP connect() / WSAConnect / ConnectEx is about to run
    child        = 2,   // a suspended child was just created: inject it?
    child_failed = 3,   // import-table edit failed: let the sweep retry after resume
    udp_send     = 4,   // a UDP send/connect to (family, dst, dst_port) from src_port
    udp_close    = 5,   // a proxied UDP socket bound to (family, src_port) is closing
    resolve_host = 6,   // getaddrinfo / GetAddrInfoW / GetAddrInfoExW hostname lookup
};

enum class verdict : uint32_t {
    direct = 0,    // call the real connect/send/getaddrinfo unchanged
    proxy  = 1,    // redirect to the loopback relay port (or synthesize DNS reply)
    block  = 2,    // fail the call with reply.error (IPv6 fallback or fail-closed DNS)
};

struct request {
    uint32_t magic;
    uint32_t version;
    uint32_t type;        // msg_type
    uint32_t child_pid;   // msg_type::child only
    uint16_t family;      // 4 or 6 (an IPv4-mapped IPv6 destination is sent as 4)
    uint16_t dst_port;    // host byte order
    uint16_t src_port;    // host byte order: the socket's bound local port
    uint16_t reserved;
    uint8_t  dst[16];     // network byte order; IPv4 in dst[0..3]
};

struct reply {
    uint32_t magic;
    uint32_t verdict;     // verdict
    uint16_t relay_port;  // verdict::proxy: 127.0.0.1 (family 4) or [::1] (family 6)
    uint16_t reserved;
    uint32_t error;       // verdict::block: the WSA error to report
};

struct dns_request {
    uint32_t magic;
    uint32_t version;     // kVersion
    uint32_t type;        // msg_type::resolve_host
    uint32_t flags;       // kDnsWantV4 | kDnsWantV6
    uint16_t host_len;    // bytes in host[] excluding NUL (1..kMaxDnsHostLen)
    uint16_t reserved;
    char     host[kMaxDnsHostLen + 1];  // ASCII/Punycode NUL-terminated hostname
};

struct dns_reply {
    uint32_t magic;
    uint32_t verdict;     // direct = OS resolver, proxy = use v4/v6 below, block = fail-closed
    uint32_t error;       // verdict::block: WSA error (WSAHOST_NOT_FOUND / WSANO_DATA / WSATRY_AGAIN)
    uint8_t  v4_count;    // 0..kMaxDnsV4Addrs
    uint8_t  v6_count;    // 0..kMaxDnsV6Addrs
    uint8_t  rcode;       // DNS RCODE (0 = NOERROR, 2 = SERVFAIL, 3 = NXDOMAIN)
    uint8_t  reserved;
    uint8_t  v4[kMaxDnsV4Addrs][4];     // network byte order
    uint8_t  v6[kMaxDnsV6Addrs][16];    // network byte order
};

static_assert(sizeof(request) == 40, "hook request layout changed: bump kVersion");
static_assert(sizeof(reply) == 16, "hook reply layout changed: bump kVersion");
static_assert(sizeof(dns_request) == 276, "hook dns_request layout changed: bump kVersion");
static_assert(sizeof(dns_reply) == 336, "hook dns_reply layout changed: bump kVersion");

} // namespace clew::hook
