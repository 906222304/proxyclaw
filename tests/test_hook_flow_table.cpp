// Hook mode: flow table, inject tracker, PE32 export lookup, and wire format.
#include "hook/hook_flow_table.hpp"
#include "hook/hook_inject_tracker.hpp"
#include "hook/hook_injector.hpp"
#include "hook/hook_protocol.hpp"
#include "hook/hook_udp_table.hpp"
#include "hook/pe32_export.hpp"

#include <aclapi.h>
#include <sddl.h>

#include <cstddef>
#include <cstring>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace std::chrono_literals;
using clew::hook::flow;
using clew::hook::flow_table;
using clew::hook::inject_tracker;
using clew::hook::make_udp_flow_key;
using clew::hook::udp_flow_key;
using clew::hook::udp_relay_index;

#define CHECK(expr) do { if (!(expr)) throw std::runtime_error(#expr); } while (false)

static const flow_table::clock::time_point t0{};

static flow v4(uint32_t ip, uint16_t port, uint32_t group = 1) {
    flow f;
    f.v4_host = ip;
    f.port = port;
    f.group_id = group;
    return f;
}

static void taken_once() {
    flow_table t;
    t.publish(false, 50000, v4(0x01010101, 443), t0);
    auto f = t.take(false, 50000, t0 + 1s);
    CHECK(f && f->v4_host == 0x01010101 && f->port == 443 && !f->ipv6);
    CHECK(!t.take(false, 50000, t0 + 1s));
    CHECK(t.snapshot().taken == 1);
}

static void families_are_separate() {
    flow_table t;
    flow six;
    six.ipv6 = true;
    six.v6[15] = 1;
    six.port = 80;
    t.publish(false, 40000, v4(0x08080808, 53), t0);
    t.publish(true, 40000, six, t0);
    auto a = t.take(true, 40000, t0);
    auto b = t.take(false, 40000, t0);
    CHECK(a && a->ipv6 && a->port == 80);
    CHECK(b && !b->ipv6 && b->port == 53);
}

static void newer_connect_replaces_older() {
    flow_table t;
    t.publish(false, 1234, v4(1, 1), t0);
    t.publish(false, 1234, v4(2, 2), t0 + 1s);
    auto f = t.take(false, 1234, t0 + 2s);
    CHECK(f && f->v4_host == 2);
    CHECK(t.snapshot().pending == 0);
}

static void stale_flows_expire() {
    flow_table t;
    t.publish(false, 1, v4(1, 1), t0);
    t.publish(false, 2, v4(2, 2), t0 + 20s);
    CHECK(!t.take(false, 1, t0 + flow_table::kMaxAge + 1s));
    t.prune(t0 + 20s + flow_table::kMaxAge + 1s);
    const auto s = t.snapshot();
    CHECK(s.pending == 0);
    CHECK(s.expired == 2);
}

static void wire_layout() {
    CHECK(sizeof(clew::hook::request) == 40);
    CHECK(sizeof(clew::hook::reply) == 16);
    CHECK(offsetof(clew::hook::request, dst) == 24);
    CHECK(offsetof(clew::hook::reply, relay_port) == 8);
    CHECK(static_cast<uint32_t>(clew::hook::msg_type::udp_send) == 4);
    CHECK(static_cast<uint32_t>(clew::hook::msg_type::udp_close) == 5);
    CHECK(static_cast<uint32_t>(clew::hook::msg_type::resolve_host) == 6);
    CHECK(sizeof(clew::hook::dns_request) == 276);
    CHECK(sizeof(clew::hook::dns_reply) == 336);
    CHECK(offsetof(clew::hook::dns_request, host) == 20);
    CHECK(offsetof(clew::hook::dns_reply, v4) == 16);
    CHECK(offsetof(clew::hook::dns_reply, v6) == 80);
}

static void child_survives_inflight_sweep() {
    inject_tracker tr;
    const inject_tracker::key parent{100, 1};
    const inject_tracker::key child{200, 2};

    // Sweep 1 captures {parent}; while it runs, decide_child() registers child.
    CHECK(tr.publish_wanted({parent}) == 1);
    const auto b1 = tr.take_wanted();
    CHECK(b1.gen == 1);
    tr.mark_child(child);
    tr.mark_swept(parent, b1.gen);
    tr.prune({parent}, b1.gen);
    CHECK(tr.is_done(parent));
    CHECK(tr.is_done(child));

    // Sweep 2 sees both: child is already done (not re-injected) and kept.
    CHECK(tr.publish_wanted({parent, child}) == 2);
    const auto b2 = tr.take_wanted();
    CHECK(tr.is_done(child));
    tr.prune({parent, child}, b2.gen);
    CHECK(tr.is_done(child));

    // Sweep 3 after child exits: child's generation (2) <= 3, so it is pruned.
    CHECK(tr.publish_wanted({parent}) == 3);
    const auto b3 = tr.take_wanted();
    tr.prune({parent}, b3.gen);
    CHECK(!tr.is_done(child));
    CHECK(tr.is_done(parent) && tr.done_count() == 1);
}

static void child_failed_enables_sweep_fallback() {
    inject_tracker tr;
    const inject_tracker::key parent{100, 1};
    const inject_tracker::key child{200, 2};

    tr.mark_swept(parent, 1);
    tr.mark_child(child);
    CHECK(tr.is_done(child));
    CHECK(tr.clear_child(child));
    CHECK(!tr.is_done(child));
    // Idempotent: a second clear_child must not report true again.
    CHECK(!tr.clear_child(child));
    // Non-child (sweep-injected) entries cannot be cleared via clear_child.
    CHECK(!tr.clear_child(parent));
    CHECK(tr.is_done(parent));
}

static void status_tracking_and_counts() {
    using clew::hook::inject_status;
    inject_tracker tr;
    const inject_tracker::key p1{101, 1};
    const inject_tracker::key p2{102, 2};
    const inject_tracker::key p3{103, 3};
    const inject_tracker::key p4{104, 4};

    CHECK(tr.publish_wanted({p1, p2, p3, p4}) == 1);
    const auto b = tr.take_wanted();
    tr.mark_swept(p1, b.gen, inject_status::injected);
    tr.mark_swept(p2, b.gen, inject_status::restricted);
    tr.mark_swept(p3, b.gen, inject_status::signed_only);
    tr.mark_swept(p4, b.gen, inject_status::failed);

    CHECK(tr.status_of(p1) == inject_status::injected);
    CHECK(tr.status_of(p2) == inject_status::restricted);
    CHECK(tr.status_of(p3) == inject_status::signed_only);
    CHECK(tr.status_of(p4) == inject_status::failed);
    CHECK(!tr.status_of({999, 9}).has_value());

    const auto c = tr.count_statuses();
    CHECK(c.injected == 1 && c.restricted == 1 && c.signed_only == 1 && c.failed == 1 &&
          c.wow64 == 0 && c.open_failed == 0);

    const auto snap = tr.snapshot_statuses();
    CHECK(snap.size() == 4 && snap.at(p2) == inject_status::restricted);

    CHECK(clew::hook::hook_skip_reason_name(inject_status::injected) == nullptr);
    CHECK(clew::hook::hook_skip_reason_name(inject_status::pending) == nullptr);
    CHECK(std::string(clew::hook::hook_skip_reason_name(inject_status::restricted)) == "hook_skip_restricted");
    CHECK(std::string(clew::hook::hook_skip_reason_name(inject_status::signed_only)) == "hook_skip_signed_only");
    CHECK(std::string(clew::hook::hook_skip_reason_name(inject_status::wow64)) == "hook_skip_wow64");
    CHECK(std::string(clew::hook::hook_skip_reason_name(inject_status::open_failed)) == "hook_skip_open_failed");
    CHECK(std::string(clew::hook::hook_skip_reason_name(inject_status::failed)) == "hook_skip_failed");

    // Pruning a departed skipped process removes it from counts and snapshot.
    CHECK(tr.publish_wanted({p1}) == 2);
    const auto b2 = tr.take_wanted();
    CHECK(tr.prune({p1}, b2.gen));
    const auto c2 = tr.count_statuses();
    CHECK(c2.injected == 1 && c2.restricted == 0 && c2.signed_only == 0 && c2.failed == 0);

    // Exited PIDs return ERROR_INVALID_PARAMETER (87); live protected PIDs return ERROR_ACCESS_DENIED (5).
    CHECK(clew::hook::is_exited_open_process_error(87u));
    CHECK(!clew::hook::is_exited_open_process_error(5u));
    CHECK(!clew::hook::is_exited_open_process_error(0u));
}

static void wr16(std::vector<uint8_t>& buf, uint32_t off, uint16_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

static void wr32(std::vector<uint8_t>& buf, uint32_t off, uint32_t v) {
    buf[off]     = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static void pe32_export_lookup() {
    // Minimal synthetic mapped PE32 image with 3 sorted exports (including 1 forwarded).
    std::vector<uint8_t> img(0x500, 0);
    img[0] = 'M';
    img[1] = 'Z';
    const uint32_t lfanew = 0x80;
    wr32(img, 0x3C, lfanew);
    wr32(img, lfanew, 0x00004550u);        // "PE\0\0"
    wr16(img, lfanew + 4, 0x014Cu);        // i386
    wr16(img, lfanew + 20, 0xE0u);         // SizeOfOptionalHeader
    wr16(img, lfanew + 24, 0x010Bu);       // PE32 optional magic
    wr32(img, lfanew + 24 + 92, 16u);      // NumberOfRvaAndSizes
    const uint32_t exp_rva = 0x200;
    const uint32_t exp_size = 0x100;
    wr32(img, lfanew + 24 + 96, exp_rva);
    wr32(img, lfanew + 24 + 100, exp_size);

    const uint32_t funcs_rva = 0x240;
    const uint32_t names_rva = 0x260;
    const uint32_t ords_rva  = 0x280;
    wr32(img, exp_rva + 20, 3u);           // NumberOfFunctions
    wr32(img, exp_rva + 24, 3u);           // NumberOfNames
    wr32(img, exp_rva + 28, funcs_rva);
    wr32(img, exp_rva + 32, names_rva);
    wr32(img, exp_rva + 36, ords_rva);

    // Functions: ord 0 -> Forwarded (inside export dir), ord 1 -> 0x12340, ord 2 -> 0x56780.
    wr32(img, funcs_rva + 0, exp_rva + 0xE0);   // forwarded target inside [exp_rva, exp_rva+exp_size)
    wr32(img, funcs_rva + 4, 0x12340u);
    wr32(img, funcs_rva + 8, 0x56780u);

    // Place third name right at end of buffer to exercise page-boundary byte-by-byte cstr fallback.
    const char* n0 = "ForwardedFn";
    const char* n1 = "LoadLibraryA";
    const char* n2 = "LoadLibraryW";
    const uint32_t s0 = 0x2A0;
    const uint32_t s1 = 0x2C0;
    const uint32_t s2 = static_cast<uint32_t>(img.size() - (std::strlen(n2) + 1));
    std::memcpy(img.data() + s0, n0, std::strlen(n0) + 1);
    std::memcpy(img.data() + s1, n1, std::strlen(n1) + 1);
    std::memcpy(img.data() + s2, n2, std::strlen(n2) + 1);

    wr32(img, names_rva + 0, s0); wr16(img, ords_rva + 0, 0);
    wr32(img, names_rva + 4, s1); wr16(img, ords_rva + 2, 1);
    wr32(img, names_rva + 8, s2); wr16(img, ords_rva + 4, 2);

    auto reader = [&](uint32_t rva, void* dst, std::size_t len) -> bool {
        if (static_cast<std::size_t>(rva) + len > img.size()) return false;
        std::memcpy(dst, img.data() + rva, len);
        return true;
    };

    CHECK(clew::hook::pe32::find_export_rva(reader, "LoadLibraryA") == 0x12340u);
    CHECK(clew::hook::pe32::find_export_rva(reader, "LoadLibraryW") == 0x56780u);
    CHECK(!clew::hook::pe32::find_export_rva(reader, "ForwardedFn").has_value());
    CHECK(!clew::hook::pe32::find_export_rva(reader, "MissingSymbol").has_value());

    // PE32+ (x64) optional header magic must be rejected.
    wr16(img, lfanew + 24, 0x020Bu);
    CHECK(!clew::hook::pe32::find_export_rva(reader, "LoadLibraryW").has_value());
}

static void udp_index_reuse_and_families() {
    udp_relay_index<int> idx;
    const uint8_t ip4_a[16] = {1, 1, 1, 1, 0xAA, 0xBB};   // trailing garbage ignored for v4
    const uint8_t ip4_b[16] = {1, 1, 1, 1, 0, 0};
    const uint8_t ip6[16]   = {0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};

    const udp_flow_key k4a = make_udp_flow_key(false, 50000, ip4_a, 53);
    const udp_flow_key k4b = make_udp_flow_key(false, 50000, ip4_b, 53);
    const udp_flow_key k6  = make_udp_flow_key(true, 50000, ip6, 53);
    CHECK(k4a == k4b);
    CHECK(!(k4a == k6));

    std::vector<int> evicted;
    std::vector<uint16_t> empty_ports;
    CHECK(idx.make_room(t0, evicted, empty_ports));
    idx.insert(k4a, 61001, /*group_id=*/1, /*pid=*/42, t0, evicted);
    CHECK(idx.make_room(t0, evicted, empty_ports));
    idx.insert(k6, 61002, /*group_id=*/1, /*pid=*/42, t0, evicted);
    CHECK(evicted.empty() && idx.size() == 2);

    // Lookup with clean v4 key finds the v4 slot and refreshes it.
    auto* found4 = idx.find_and_touch(k4b, /*group_id=*/2, /*pid=*/42, t0 + 10s);
    CHECK(found4 && *found4 == 61001);
    auto* found6 = idx.lookup_inbound(k6, t0 + 10s);
    CHECK(found6 && *found6 == 61002);

    // Close only family=4; IPv6 slot on the same app_port stays open and
    // app_port is NOT reported empty while v6 remains.
    CHECK(idx.mark_socket_closed(/*pid=*/99, 50000, 4, t0 + 11s) == 0);   // wrong pid
    CHECK(idx.mark_socket_closed(/*pid=*/42, 50000, 4, t0 + 11s) == 1);
    // Still reachable during the 3s grace window.
    CHECK(idx.prune(t0 + 13s, evicted, empty_ports) == 0);
    CHECK(idx.lookup_inbound(k4b, t0 + 13s) != nullptr);
    // Pruned once grace window elapses.
    CHECK(idx.prune(t0 + 11s + udp_relay_index<int>::kCloseGrace, evicted, empty_ports) == 1);
    CHECK(evicted.size() == 1 && evicted[0] == 61001);
    CHECK(empty_ports.empty());
    CHECK(idx.has_port(50000));

    // Close family=0 (both) reaps the remaining v6 slot and reports app_port empty.
    evicted.clear();
    CHECK(idx.mark_socket_closed(/*pid=*/42, 50000, 0, t0 + 20s) == 1);
    CHECK(idx.prune(t0 + 20s + udp_relay_index<int>::kCloseGrace, evicted, empty_ports) == 1);
    CHECK(evicted.size() == 1 && evicted[0] == 61002);
    CHECK(empty_ports.size() == 1 && empty_ports[0] == 50000);
    CHECK(!idx.has_port(50000) && idx.size() == 0);
}

static void udp_index_cap_and_idle_eviction() {
    udp_relay_index<int> idx(/*max_relays=*/2);
    const uint8_t d1[4] = {1, 1, 1, 1};
    const uint8_t d2[4] = {8, 8, 8, 8};
    const uint8_t d3[4] = {9, 9, 9, 9};
    const auto k1 = make_udp_flow_key(false, 51001, d1, 53);
    const auto k2 = make_udp_flow_key(false, 51002, d2, 53);
    const auto k3 = make_udp_flow_key(false, 51003, d3, 53);

    std::vector<int> evicted;
    std::vector<uint16_t> empty_ports;
    CHECK(idx.make_room(t0, evicted, empty_ports));
    idx.insert(k1, 101, 0, 10, t0, evicted);
    CHECK(idx.make_room(t0 + 1s, evicted, empty_ports));
    idx.insert(k2, 102, 0, 10, t0 + 1s, evicted);

    // At cap with both actively open -> refuse rather than killing live flows.
    CHECK(!idx.make_room(t0 + 2s, evicted, empty_ports));

    // Marking k1 closing allows make_room to evict k1 immediately even inside
    // the grace window so a new active flow can proceed.
    CHECK(idx.mark_socket_closed(10, 51001, 4, t0 + 2s) == 1);
    CHECK(idx.make_room(t0 + 3s, evicted, empty_ports));
    CHECK(evicted.size() == 1 && evicted[0] == 101);
    CHECK(empty_ports.size() == 1 && empty_ports[0] == 51001);
    idx.insert(k3, 103, 0, 10, t0 + 3s, evicted);

    // After idle timeout, k2 expires while k3 (refreshed later) survives.
    evicted.clear();
    empty_ports.clear();
    CHECK(idx.find_and_touch(k3, 0, 10, t0 + 50s) != nullptr);
    CHECK(idx.prune(t0 + 1s + udp_relay_index<int>::kIdleTimeout, evicted, empty_ports) == 1);
    CHECK(evicted.size() == 1 && evicted[0] == 102);
    CHECK(empty_ports.size() == 1 && empty_ports[0] == 51002);
    CHECK(idx.size() == 1 && idx.has_port(51003));
}

static void system_host_and_console_path_checks() {
    using clew::hook::inject_result;
    using clew::hook::inject_status;
    using clew::hook::inject_tracker;

    CHECK(std::string(clew::hook::inject_status_name(inject_status::system_host)) == "system_host");
    CHECK(std::string(clew::hook::inject_result_name(inject_result::system_host)) == "system_host");
    CHECK(!clew::hook::inject_status_is_uninjected(inject_status::system_host));
    CHECK(clew::hook::hook_skip_reason_name(inject_status::system_host) == nullptr);

    inject_tracker tr;
    const inject_tracker::key p_sys{555, 5};
    CHECK(tr.publish_wanted({p_sys}) == 1);
    const auto b = tr.take_wanted();
    tr.mark_swept(p_sys, b.gen, inject_status::system_host);
    CHECK(tr.status_of(p_sys) == inject_status::system_host);
    const auto c = tr.count_statuses();
    CHECK(c.injected == 0 && c.wow64 == 0 && c.restricted == 0 &&
          c.signed_only == 0 && c.open_failed == 0 && c.failed == 0);

    constexpr std::wstring_view sys32 = L"C:\\Windows\\System32";
    constexpr std::wstring_view wow64 = L"C:\\Windows\\SysWOW64";
    CHECK(clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\System32\\conhost.exe", sys32));
    CHECK(clew::hook::is_trusted_system_console_host_path(
        L"c:\\windows\\system32\\CONHOST.EXE", L"C:\\Windows\\System32\\"));
    CHECK(clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\SysWOW64\\conhost.exe", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"D:\\foo\\conhost.exe", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\System32\\sub\\conhost.exe", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\System32sub\\conhost.exe", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\System32\\conhost.exe.evil", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"C:\\Windows\\System32\\cmd.exe", sys32, wow64));
    CHECK(!clew::hook::is_trusted_system_console_host_path(
        L"\\conhost.exe", L""));
}

#ifdef _WIN64
static void set_protected_dacl(const std::wstring& path, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, &sd, nullptr) != FALSE);
    PACL dacl = nullptr;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    const BOOL got_dacl = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    CHECK(got_dacl != FALSE && present != FALSE);
    const DWORD rc = SetNamedSecurityInfoW(
        const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
    LocalFree(sd);
    CHECK(rc == ERROR_SUCCESS);
}

static void dll_access_precheck() {
    wchar_t tmp_dir[MAX_PATH]{};
    const DWORD n = GetTempPathW(static_cast<DWORD>(sizeof(tmp_dir) / sizeof(tmp_dir[0])), tmp_dir);
    CHECK(n > 0 && n < MAX_PATH);
    const std::wstring path =
        std::wstring(tmp_dir, static_cast<std::size_t>(n)) +
        L"proxyclaw_hook_acl_test_" + std::to_wstring(GetCurrentProcessId()) + L".dll";

    // Missing file fails open so normal LoadLibraryW error reporting applies.
    DeleteFileW(path.c_str());
    CHECK(clew::hook::process_can_access_dll(GetCurrentProcess(), path));

    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | WRITE_DAC, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    CloseHandle(f);

    struct file_cleanup {
        std::wstring p;
        ~file_cleanup() {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd, nullptr)) {
                PACL dacl = nullptr;
                BOOL present = FALSE, defaulted = FALSE;
                if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present) {
                    SetNamedSecurityInfoW(
                        const_cast<wchar_t*>(p.c_str()), SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, dacl, nullptr);
                }
                LocalFree(sd);
            }
            DeleteFileW(p.c_str());
        }
    } guard{path};

    HANDLE real_proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(real_proc != nullptr);
    struct proc_closer {
        HANDLE h{nullptr};
        ~proc_closer() { if (h) CloseHandle(h); }
    } proc_guard{real_proc};

    set_protected_dacl(path, L"D:P(A;;FA;;;WD)");
    CHECK(clew::hook::process_can_access_dll(GetCurrentProcess(), path));
    CHECK(clew::hook::process_can_access_dll(real_proc, path));

    set_protected_dacl(path, L"D:P(D;;FRFX;;;WD)(A;;FA;;;WD)");
    CHECK(!clew::hook::process_can_access_dll(GetCurrentProcess(), path));
    CHECK(!clew::hook::process_can_access_dll(real_proc, path));
}
#endif

int main() {
    const std::pair<const char*, void(*)()> cases[] = {
        {"a flow is taken once", taken_once},
        {"IPv4 and IPv6 ports are separate keys", families_are_separate},
        {"a newer connect from the same port replaces the older", newer_connect_replaces_older},
        {"stale flows expire", stale_flows_expire},
        {"wire layout is fixed", wire_layout},
        {"child registered during sweep is not pruned prematurely", child_survives_inflight_sweep},
        {"child_failed clears only child entries for sweep fallback", child_failed_enables_sweep_fallback},
        {"inject_status tracking, snapshots, and skip reason mapping", status_tracking_and_counts},
        {"PE32 export lookup resolves x86 symbols and rejects forwarded/PE64", pe32_export_lookup},
        {"udp relay index separates families, reuses slots, and honors close grace", udp_index_reuse_and_families},
        {"udp relay index enforces cap and idle expiry", udp_index_cap_and_idle_eviction},
        {"system_host status invariants and trusted conhost path matching", system_host_and_console_path_checks},
#ifdef _WIN64
        {"process_can_access_dll enforces DLL read/execute DACL", dll_access_precheck},
#endif
    };
    int failures = 0;
    for (const auto& [name, test] : cases) {
        try { test(); std::cout << "PASS " << name << '\n'; }
        catch (const std::exception& e) { ++failures; std::cerr << "FAIL " << name << ": " << e.what() << '\n'; }
    }
    return failures ? 1 : 0;
}
