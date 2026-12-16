#include "hook/hook_mode.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <future>
#include <set>
#include <string_view>
#include <utility>

#include "core/exe_paths.hpp"
#include "core/ip_family.hpp"
#include "core/log.hpp"
#include "rules/rule_engine_v3.hpp"

namespace clew::hook {

namespace {

constexpr auto  kSweepPeriod         = std::chrono::seconds(1);
constexpr auto  kDecisionTimeout     = std::chrono::seconds(2);
constexpr DWORD kDnsResolveTimeoutMs = 5500;
constexpr DWORD kDnsPipeIoTimeoutMs  = 2000;
constexpr int   kControlPipeThreads  = 16;
constexpr int   kDnsPipeThreads      = 16;

uint32_t v4_host_order(const uint8_t* b) {
    return (uint32_t{b[0]} << 24) | (uint32_t{b[1]} << 16) | (uint32_t{b[2]} << 8) | b[3];
}

bool is_v4_unroutable(uint32_t ip) {
    return (ip >> 24) == 127 || ip == 0;
}

bool is_v4_udp_unroutable(uint32_t ip) {
    return is_v4_unroutable(ip) || (ip >> 28) == 0xEu || ip == 0xFFFFFFFFu;
}

reply make_reply(verdict v, uint16_t port = 0, uint32_t error = 0) {
    reply r{};
    r.magic = kMagic;
    r.verdict = static_cast<uint32_t>(v);
    r.relay_port = port;
    r.error = error;
    return r;
}

dns_reply make_dns_reply(verdict v, uint32_t error = 0, uint8_t rcode = 0) {
    dns_reply r{};
    r.magic = kMagic;
    r.verdict = static_cast<uint32_t>(v);
    r.error = error;
    r.rcode = rcode;
    return r;
}

} // namespace

mode::mode(asio::io_context& ioc, strand_type& strand, domain::process_tree_manager& tree_mgr,
           const proxy_group_table& groups, Socks5UdpManager& udp_mgr, ipv6_egress& egress,
           DecisionLog* decisions, const std::atomic<bool>& ipv6_block,
           const std::atomic<bool>& ipv6_proxy, session_limiter* tcp_limiter,
           DnsResolver* dns_resolver)
    : ioc_(ioc)
    , strand_(strand)
    , tree_mgr_(tree_mgr)
    , groups_(groups)
    , egress_(egress)
    , decisions_(decisions)
    , ipv6_block_(ipv6_block)
    , ipv6_proxy_(ipv6_proxy)
    , dns_resolver_(dns_resolver)
    , self_pid_(GetCurrentProcessId())
    , acceptor_v4_(ioc, flows_, groups, false, nullptr, tcp_limiter, dns_resolver)
    , acceptor_v6_(ioc, flows_, groups, true, &egress, tcp_limiter, dns_resolver)
    , udp_relay_(ioc, udp_mgr, dns_resolver)
    , sweep_timer_(ioc)
{}

mode::~mode() { stop(); }

bool mode::start(const std::filesystem::path& dll64, const std::filesystem::path& dll32) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(dll64, ec)) {
        PC_LOG_ERROR("[HOOK] {} not found next to proxyclaw.exe: hook mode cannot intercept anything",
                     clew::path_to_utf8(dll64.filename()));
        return false;
    }
    dll_path_ = dll64.wstring();
    dll32_path_.clear();
    if (!dll32.empty() && std::filesystem::is_regular_file(dll32, ec)) {
        dll32_path_ = dll32.wstring();
    } else if (!dll32.empty()) {
        PC_LOG_WARN("[HOOK] {} not found next to proxyclaw.exe: 32-bit (WOW64) processes will be skipped",
                    clew::path_to_utf8(dll32.filename()));
    }
    enable_debug_privilege();

    const uint16_t p4 = acceptor_v4_.start();
    const uint16_t p6 = acceptor_v6_.start();
    port_v4_.store(p4, std::memory_order_relaxed);
    port_v6_.store(p6, std::memory_order_relaxed);
    if (p4 == 0) {
        acceptor_v6_.stop();
        port_v6_.store(0, std::memory_order_relaxed);
        PC_LOG_ERROR("[HOOK] relay listener failed: hook mode disabled");
        return false;
    }

    udp_relay_.start();

    pipe_ = std::make_unique<pipe_server>(
        [this](const request& req, DWORD pid) { return on_request(req, pid); });
    if (!pipe_->start(kControlPipeThreads)) {
        udp_relay_.stop();
        acceptor_v4_.stop();
        acceptor_v6_.stop();
        port_v4_.store(0, std::memory_order_relaxed);
        port_v6_.store(0, std::memory_order_relaxed);
        pipe_.reset();
        return false;
    }

    dns_stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    dns_pipe_ = std::make_unique<dns_pipe_server>(
        [this](const dns_request& req, DWORD pid) { return on_dns_request(req, pid); },
        kDnsPipeName, kDnsPipeIoTimeoutMs);
    if (!dns_stop_event_ || !dns_pipe_->start(kDnsPipeThreads)) {
        if (dns_pipe_) { dns_pipe_->stop(); dns_pipe_.reset(); }
        if (dns_stop_event_) { CloseHandle(dns_stop_event_); dns_stop_event_ = nullptr; }
        pipe_->stop();
        pipe_.reset();
        udp_relay_.stop();
        acceptor_v4_.stop();
        acceptor_v6_.stop();
        port_v4_.store(0, std::memory_order_relaxed);
        port_v6_.store(0, std::memory_order_relaxed);
        return false;
    }

    running_ = true;
    injector_ = std::jthread([this](std::stop_token st) { injector_loop(st); });
    asio::post(strand_, [this] { schedule_sweep(); });
    PC_LOG_INFO("[HOOK] interception mode: hook (relay {} / {}, dll64 {}, dll32 {})",
                p4, p6, clew::path_to_utf8(dll64),
                dll32_path_.empty() ? std::string("none") : clew::path_to_utf8(dll32));
    return true;
}

void mode::stop() {
    if (!running_.exchange(false)) return;
    // Wake any in-flight DNS pipe lookups before joining the pipe threads.
    if (dns_stop_event_) SetEvent(dns_stop_event_);
    // The pipes first: nothing new gets decided while the rest goes down.
    if (pipe_) pipe_->stop();
    if (dns_pipe_) dns_pipe_->stop();
    if (dns_stop_event_) { CloseHandle(dns_stop_event_); dns_stop_event_ = nullptr; }
    asio::post(strand_, [this] { sweep_timer_.cancel(); });
    if (injector_.joinable()) {
        injector_.request_stop();
        inj_cv_.notify_all();
        injector_.join();
    }
    udp_relay_.stop();
    acceptor_v4_.stop();
    acceptor_v6_.stop();
    PC_LOG_INFO("[HOOK] stopped (proxy={} direct={} block={} udp_proxy={} udp_direct={} "
                "udp_block={} dns_proxy={} dns_bypass={} dns_failed={} injected={} children={})",
                n_proxy_.load(), n_direct_.load(), n_block_.load(),
                n_udp_proxy_.load(), n_udp_direct_.load(), n_udp_block_.load(),
                n_dns_proxied_.load(), n_dns_bypass_.load(), n_dns_failed_.load(),
                n_inject_ok_.load(), n_child_inject_.load());
}

// ---------------------------------------------------------------------------
// Pipe side: hop onto the strand, wait (bounded) for its answer.

reply mode::on_request(const request& req, DWORD client_pid) {
    if (!running_) return make_reply(verdict::direct);
    const auto type = static_cast<msg_type>(req.type);
    if (type == msg_type::udp_close) {
        udp_relay_.on_socket_close(client_pid, req.src_port, req.family);
        return make_reply(verdict::direct);
    }

    domain::prefetched_pid_chain prefetched;
    if (type == msg_type::child) {
        if (req.child_pid != 0 && req.child_pid != self_pid_) {
            prefetched = domain::process_tree_manager::prefetch_live_chain(req.child_pid, 3);
        }
    } else if (type == msg_type::connect || type == msg_type::udp_send) {
        if (client_pid != 0 && client_pid != self_pid_) {
            prefetched = domain::prefetched_pid_chain{client_pid, query_live_psn(client_pid), {}};
        }
    }

    auto done = std::make_shared<std::promise<reply>>();
    auto fut = done->get_future();
    asio::post(strand_, [this, req, client_pid, type, done, prefetched = std::move(prefetched)] {
        try {
            if (type == msg_type::connect)           done->set_value(decide_connect(req, client_pid, &prefetched));
            else if (type == msg_type::udp_send)     done->set_value(decide_udp(req, client_pid, &prefetched));
            else if (type == msg_type::child)        done->set_value(decide_child(client_pid, req.child_pid, &prefetched));
            else if (type == msg_type::child_failed) done->set_value(on_child_failed(client_pid, req.child_pid));
            else                                     done->set_value(make_reply(verdict::direct));
        } catch (...) {
            done->set_value(make_reply(verdict::direct));
        }
    });
    if (fut.wait_for(kDecisionTimeout) != std::future_status::ready) {
        n_timeout_.fetch_add(1);
        PC_LOG_WARN("[HOOK] decision for PID {} timed out: direct", client_pid);
        return make_reply(verdict::direct);
    }
    return fut.get();
}

dns_reply mode::on_dns_request(const dns_request& req, DWORD client_pid) {
    if (!running_ || !dns_resolver_) return make_dns_reply(verdict::direct);
    if (static_cast<msg_type>(req.type) != msg_type::resolve_host) {
        return make_dns_reply(verdict::direct);
    }
    if (req.host_len == 0 || req.host_len > kMaxDnsHostLen) {
        return make_dns_reply(verdict::direct);
    }
    const bool want_v4 = (req.flags & kDnsWantV4) != 0;
    const bool want_v6 = (req.flags & kDnsWantV6) != 0;
    if (!want_v4 && !want_v6) return make_dns_reply(verdict::direct);

    std::string host(req.host, req.host_len);
    if (host.find('\0') != std::string::npos) return make_dns_reply(verdict::direct);

    domain::prefetched_pid_chain prefetched;
    if (client_pid != 0 && client_pid != self_pid_) {
        prefetched = domain::prefetched_pid_chain{client_pid, query_live_psn(client_pid), {}};
    }

    // Quick strand check: only proxied processes get proxied DNS resolution.
    auto pid_done = std::make_shared<std::promise<dns_pid_decision>>();
    auto pid_fut = pid_done->get_future();
    asio::post(strand_, [this, client_pid, pid_done, prefetched = std::move(prefetched)] {
        try {
            pid_done->set_value(classify_dns_pid(client_pid, &prefetched));
        } catch (...) {
            pid_done->set_value(dns_pid_decision{});
        }
    });
    if (pid_fut.wait_for(kDecisionTimeout) != std::future_status::ready) {
        n_timeout_.fetch_add(1);
        PC_LOG_WARN("[HOOK-DNS] PID {} classify timed out: direct", client_pid);
        return make_dns_reply(verdict::direct);
    }
    const dns_pid_decision dec = pid_fut.get();
    if (!dec.proxied) {
        n_dns_direct_.fetch_add(1);
        return make_dns_reply(verdict::direct);
    }

    // Built-in LAN / single-label / custom bypass suffixes resolve via OS DNS.
    if (dns_resolver_->check_bypass_and_count(host)) {
        n_dns_bypass_.fetch_add(1);
        return make_dns_reply(verdict::direct);
    }

    // Malformed DNS wire name (e.g., empty label ".." or >63-byte label): let
    // Winsock return its native validation error directly.
    if (dns_wire::build_query(host, dns_wire::kTypeA).empty()) {
        n_dns_direct_.fetch_add(1);
        return make_dns_reply(verdict::direct);
    }

    struct dns_wait_state {
        HANDLE event{nullptr};
        DnsHostResult result;
        std::atomic<bool> completed{false};
        dns_wait_state() : event(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
        ~dns_wait_state() { if (event) CloseHandle(event); }
    };
    auto wait_st = std::make_shared<dns_wait_state>();
    if (!wait_st->event || !dns_stop_event_) return make_dns_reply(verdict::direct);

    asio::co_spawn(
        ioc_,
        dns_resolver_->async_resolve_host(dec.group_id, host, want_v4, want_v6,
                                          /*check_bypass=*/false),
        [wait_st](std::exception_ptr ep, DnsHostResult r) {
            if (!ep) wait_st->result = std::move(r);
            wait_st->completed.store(true, std::memory_order_release);
            if (wait_st->event) SetEvent(wait_st->event);
        });

    HANDLE events[2] = {wait_st->event, dns_stop_event_};
    const DWORD w = WaitForMultipleObjects(2, events, FALSE, kDnsResolveTimeoutMs);
    if (w == WAIT_OBJECT_0 + 1) {
        // ProxyClaw is shutting down -> fail open so app does not hang.
        return make_dns_reply(verdict::direct);
    }
    if (w != WAIT_OBJECT_0 || !wait_st->completed.load(std::memory_order_acquire)) {
        n_dns_failed_.fetch_add(1);
        PC_LOG_WARN("[HOOK-DNS] PID {} resolve '{}' timed out (fail-closed)", client_pid, host);
        return make_dns_reply(verdict::block, WSATRY_AGAIN, 2);
    }

    const DnsHostResult& res = wait_st->result;
    if (res.action == DnsAction::bypass) {
        n_dns_bypass_.fetch_add(1);
        return make_dns_reply(verdict::direct);
    }
    if (res.action == DnsAction::failed) {
        n_dns_failed_.fetch_add(1);
        return make_dns_reply(verdict::block, WSATRY_AGAIN, res.rcode);
    }
    if (res.action == DnsAction::blocked_aaaa) {
        n_dns_proxied_.fetch_add(1);
        return make_dns_reply(verdict::block, WSANO_DATA, 0);
    }
    if (res.rcode == 3) {
        n_dns_proxied_.fetch_add(1);
        return make_dns_reply(verdict::block, WSAHOST_NOT_FOUND, 3);
    }
    if (res.rcode != 0) {
        n_dns_failed_.fetch_add(1);
        return make_dns_reply(verdict::block, WSATRY_AGAIN, res.rcode);
    }
    if (res.ipv4_host.empty() && res.ipv6.empty()) {
        n_dns_proxied_.fetch_add(1);
        return make_dns_reply(verdict::block, WSANO_DATA, 0);
    }

    dns_reply rep = make_dns_reply(verdict::proxy, 0, 0);
    const size_t n4 = (std::min)(res.ipv4_host.size(), static_cast<size_t>(kMaxDnsV4Addrs));
    for (size_t i = 0; i < n4; ++i) {
        const uint32_t net = htonl(res.ipv4_host[i]);
        std::memcpy(rep.v4[i], &net, 4);
    }
    rep.v4_count = static_cast<uint8_t>(n4);

    const size_t n6 = (std::min)(res.ipv6.size(), static_cast<size_t>(kMaxDnsV6Addrs));
    for (size_t i = 0; i < n6; ++i) {
        std::memcpy(rep.v6[i], res.ipv6[i].data(), 16);
    }
    rep.v6_count = static_cast<uint8_t>(n6);

    n_dns_proxied_.fetch_add(1);
    PC_LOG_DEBUG("[HOOK-DNS] PID={} group={} '{}' -> {} v4, {} v6",
                 client_pid, dec.group_id, host, n4, n6);
    return rep;
}

// ---------------------------------------------------------------------------
// Strand side.

mode::dns_pid_decision mode::classify_dns_pid(DWORD pid,
                                              const domain::prefetched_pid_chain* prefetched) {
    if (pid == 0 || pid == self_pid_) return {};
    if (!tree_mgr_.resolve_pid_now(pid, prefetched)) return {};
    const auto& tree = tree_mgr_.tree();
    const uint32_t idx = tree.find_by_pid(pid);
    if (idx == INVALID_IDX) return {};
    const auto& entry = tree.at(idx);
    if (!entry.alive || !entry.is_proxied()) return {};
    return dns_pid_decision{true, entry.group_id};
}

reply mode::decide_connect(const request& req, DWORD pid,
                           const domain::prefetched_pid_chain* prefetched) {
    DecisionRecord rec;
    rec.pid = pid;
    rec.reason = decision_reason::not_proxied;
    const bool v6 = req.family == 6;
    auto direct = [&](decision_reason why) {
        rec.reason = why;
        record(req, pid, decision_proto::tcp, rec);
        n_direct_.fetch_add(1);
        return make_reply(verdict::direct);
    };

    if (pid == self_pid_) return direct(decision_reason::self);
    if (!v6 && is_v4_unroutable(v4_host_order(req.dst))) return direct(decision_reason::global_exclude);

    if (!tree_mgr_.resolve_pid_now(pid, prefetched)) return direct(decision_reason::unknown_pid);
    const auto& tree = tree_mgr_.tree();
    const uint32_t idx = tree.find_by_pid(pid);
    if (idx == INVALID_IDX) return direct(decision_reason::unknown_pid);
    const auto& entry = tree.at(idx);
    rec.psn = entry.psn;
    const auto& rules = tree_mgr_.rules();
    if (!entry.alive || !entry.is_proxied()) {
        if (const auto excl = rules.child_excluded_origin(entry); excl.policy_id != 0) {
            rec.source = excl.source;
            rec.policy_id = excl.policy_id;
            return direct(decision_reason::rule_exclude_child);
        }
        return direct(decision_reason::not_proxied);
    }

    const auto origin = rules.origin_of(entry);
    rec.source = origin.source;
    rec.policy_id = origin.policy_id;

    flow f;
    f.port = req.dst_port;
    f.group_id = entry.group_id;
    f.pid = pid;
    uint16_t relay = relay_port_v4();

    if (!v6) {
        f.v4_host = v4_host_order(req.dst);
        const bool is_dns = (req.dst_port == 53 && is_v4_dns_interceptable(f.v4_host));
        const auto why = is_dns
            ? rules.dns_route_reason(tree, pid, f.v4_host, req.dst_port)
            : rules.route_reason(tree, pid, false, f.v4_host, req.dst_port);
        if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
    } else {
        std::memcpy(f.v6.data(), req.dst, 16);
        const bool is_dns = (req.dst_port == 53 && is_v6_dns_interceptable(req.dst));
        if (is_dns) {
            const auto why = rules.dns_route_reason_v6(tree, pid, req.dst, req.dst_port);
            if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
            const uint16_t p6 = relay_port_v6();
            if (p6 == 0) {
                if (!ipv6_block_.load(std::memory_order_relaxed)) return direct(decision_reason::ipv6);
                rec.reason = decision_reason::ipv6_blocked;
                record(req, pid, decision_proto::tcp, rec);
                n_block_.fetch_add(1);
                return make_reply(verdict::block, 0, WSAENETUNREACH);
            }
            f.ipv6 = true;
            relay = p6;
        } else {
            const auto why = rules.route_reason_v6(tree, pid, false, is_local_scope_ipv6(req.dst),
                                                   req.dst, req.dst_port);
            if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
            if (!ipv6_block_.load(std::memory_order_relaxed)) return direct(decision_reason::ipv6);
            const uint16_t p6 = relay_port_v6();
            const bool proxy_v6 = ipv6_proxy_.load(std::memory_order_relaxed) && p6 != 0;
            if (!proxy_v6 || egress_.unavailable(entry.group_id)) {
                rec.reason = proxy_v6 ? decision_reason::ipv6_no_egress : decision_reason::ipv6_blocked;
                record(req, pid, decision_proto::tcp, rec);
                n_block_.fetch_add(1);
                return make_reply(verdict::block, 0, WSAENETUNREACH);
            }
            f.ipv6 = true;
            relay = p6;
        }
    }

    if (!flows_.publish(v6, req.src_port, f)) {
        if (v6) {
            rec.reason = decision_reason::ipv6_blocked;
            record(req, pid, decision_proto::tcp, rec);
            n_block_.fetch_add(1);
            return make_reply(verdict::block, 0, WSAENETUNREACH);
        }
        return direct(decision_reason::pool_exhausted);
    }
    rec.verdict = decision_verdict::proxied;
    rec.reason = decision_reason::none;
    rec.group_id = entry.group_id;
    record(req, pid, decision_proto::tcp, rec);
    n_proxy_.fetch_add(1);
    PC_LOG_DEBUG("[HOOK] proxy PID={} port={} group={} -> relay {}", pid, req.src_port,
                 entry.group_id, relay);
    return make_reply(verdict::proxy, relay);
}

reply mode::decide_udp(const request& req, DWORD pid,
                       const domain::prefetched_pid_chain* prefetched) {
    DecisionRecord rec;
    rec.pid = pid;
    rec.reason = decision_reason::not_proxied;
    const bool v6 = req.family == 6;
    auto direct = [&](decision_reason why) {
        rec.reason = why;
        record(req, pid, decision_proto::udp, rec);
        n_udp_direct_.fetch_add(1);
        return make_reply(verdict::direct);
    };

    if (pid == self_pid_) return direct(decision_reason::self);
    if (req.src_port == 0 || req.dst_port == 0) return direct(decision_reason::global_exclude);
    if (!v6 && is_v4_udp_unroutable(v4_host_order(req.dst)))
        return direct(decision_reason::global_exclude);

    if (!tree_mgr_.resolve_pid_now(pid, prefetched)) return direct(decision_reason::unknown_pid);
    const auto& tree = tree_mgr_.tree();
    const uint32_t idx = tree.find_by_pid(pid);
    if (idx == INVALID_IDX) return direct(decision_reason::unknown_pid);
    const auto& entry = tree.at(idx);
    rec.psn = entry.psn;
    const auto& rules = tree_mgr_.rules();
    if (!entry.alive || !entry.is_proxied()) {
        if (const auto excl = rules.child_excluded_origin(entry); excl.policy_id != 0) {
            rec.source = excl.source;
            rec.policy_id = excl.policy_id;
            return direct(decision_reason::rule_exclude_child);
        }
        return direct(decision_reason::not_proxied);
    }

    const auto origin = rules.origin_of(entry);
    rec.source = origin.source;
    rec.policy_id = origin.policy_id;

    bool is_dns = false;
    if (!v6) {
        const uint32_t dst_ip = v4_host_order(req.dst);
        is_dns = (dns_resolver_ != nullptr && req.dst_port == 53 && is_v4_dns_interceptable(dst_ip));
        const auto why = is_dns
            ? rules.dns_route_reason(tree, pid, dst_ip, req.dst_port)
            : rules.route_reason(tree, pid, true, dst_ip, req.dst_port);
        if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
    } else {
        is_dns = (dns_resolver_ != nullptr && req.dst_port == 53 && is_v6_dns_interceptable(req.dst));
        if (is_dns) {
            const auto why = rules.dns_route_reason_v6(tree, pid, req.dst, req.dst_port);
            if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
        } else {
            const auto why = rules.route_reason_v6(tree, pid, true, is_local_scope_ipv6(req.dst),
                                                   req.dst, req.dst_port);
            if (why != IpExcludeReason::none) return direct(to_decision_reason(why));
            if (!ipv6_block_.load(std::memory_order_relaxed)) return direct(decision_reason::ipv6);
            const bool proxy_v6 = ipv6_proxy_.load(std::memory_order_relaxed) && relay_port_v6() != 0;
            if (!proxy_v6 || egress_.unavailable(entry.group_id)) {
                rec.reason = proxy_v6 ? decision_reason::ipv6_no_egress : decision_reason::ipv6_blocked;
                record(req, pid, decision_proto::udp, rec);
                n_udp_block_.fetch_add(1);
                return make_reply(verdict::block, 0, WSAENETUNREACH);
            }
        }
    }

    const uint16_t relay = udp_relay_.ensure_flow(v6, req.src_port, req.dst, req.dst_port,
                                                  entry.group_id, pid, is_dns);
    if (relay == 0) {
        if (v6) {
            rec.reason = decision_reason::ipv6_blocked;
            record(req, pid, decision_proto::udp, rec);
            n_udp_block_.fetch_add(1);
            return make_reply(verdict::block, 0, WSAENETUNREACH);
        }
        return direct(decision_reason::pool_exhausted);
    }

    rec.verdict = decision_verdict::proxied;
    rec.reason = decision_reason::none;
    rec.group_id = entry.group_id;
    record(req, pid, decision_proto::udp, rec);
    n_udp_proxy_.fetch_add(1);
    PC_LOG_DEBUG("[HOOK-UDP] proxy PID={} port={} group={} -> relay {}", pid, req.src_port,
                 entry.group_id, relay);
    return make_reply(verdict::proxy, relay);
}

reply mode::decide_child(DWORD parent, DWORD child,
                         const domain::prefetched_pid_chain* prefetched) {
    // The child is suspended and not in the tree yet (ETW is ~1-2 s behind):
    // resolve it now, which classifies it with its ancestors' rules.
    if (child == 0 || child == self_pid_ || !tree_mgr_.resolve_pid_now(child, prefetched)) {
        n_child_skip_.fetch_add(1);
        return make_reply(verdict::direct);
    }
    const auto& tree = tree_mgr_.tree();
    const uint32_t idx = tree.find_by_pid(child);
    if (idx == INVALID_IDX || !tree.at(idx).is_proxied()) {
        n_child_skip_.fetch_add(1);
        return make_reply(verdict::direct);
    }
    {
        // The DLL injects it itself; stamp it for the next sweep generation so
        // an in-flight sweep cannot prune it before the child appears in wanted.
        std::lock_guard lock(inj_mu_);
        tracker_.mark_child({child, tree.at(idx).psn});
    }
    n_child_inject_.fetch_add(1);
    notify_status_changed();
    PC_LOG_DEBUG("[HOOK] child PID={} of PID={} gets the DLL", child, parent);
    return make_reply(verdict::proxy);
}

reply mode::on_child_failed(DWORD parent, DWORD child) {
    if (child == 0) return make_reply(verdict::direct);
    const auto& tree = tree_mgr_.tree();
    const uint32_t idx = tree.find_by_pid(child);
    bool cleared = false;
    if (idx != INVALID_IDX) {
        std::lock_guard lock(inj_mu_);
        cleared = tracker_.clear_child({child, tree.at(idx).psn});
    }
    if (cleared) {
        n_child_inject_.fetch_sub(1);
        n_child_skip_.fetch_add(1);
        notify_status_changed();
        PC_LOG_WARN("[HOOK] child PID={} of PID={}: import-table injection failed; will retry on sweep",
                    child, parent);
        // Kick the injector immediately so a fallback or cross-arch child
        // doesn't wait up to kSweepPeriod after ResumeThread.
        publish_wanted_now();
    }
    return make_reply(verdict::direct);
}

void mode::record(const request& req, DWORD pid, decision_proto proto, DecisionRecord& rec) {
    if (!decisions_) return;
    rec.pid = pid;
    rec.proto = proto;
    rec.local_port = req.src_port;
    rec.remote_port = req.dst_port;
    if (req.family == 6) {
        rec.flags |= decision_flags::IPV6;
        // Host-order words, least significant first (ip_family.hpp).
        for (int i = 0; i < 4; ++i)
            rec.remote_addr[3 - i] = v4_host_order(req.dst + i * 4);
    } else {
        rec.remote_addr[0] = v4_host_order(req.dst);
    }
    rec.config_version = tree_mgr_.rules().config_version();
    rec.at_ms = decision_now_ms();
    decisions_->record(rec);
}

void mode::publish_wanted_now() {
    if (!running_) return;
    std::vector<key> wanted;
    std::unordered_map<uint32_t, std::string> names;
    for (const auto& e : tree_mgr_.tree().entries()) {
        if (e.alive && e.is_proxied() && e.pid != self_pid_ && e.pid > 4) {
            wanted.emplace_back(e.pid, e.psn);
            if (e.name_u8[0] != '\0') {
                names.try_emplace(e.pid, e.name_u8);
            }
        }
    }
    {
        std::lock_guard lock(inj_mu_);
        wanted_names_ = std::move(names);
        tracker_.publish_wanted(std::move(wanted));
    }
    inj_cv_.notify_one();
}

void mode::schedule_sweep() {
    if (!running_) return;
    publish_wanted_now();
    flows_.prune();
    udp_relay_.prune();
    sweep_timer_.expires_after(kSweepPeriod);
    sweep_timer_.async_wait(asio::bind_executor(strand_, [this](const std::error_code& ec) {
        if (!ec) schedule_sweep();
    }));
}

// ---------------------------------------------------------------------------
// Injector thread: OpenProcess / CreateRemoteThread can block for seconds,
// so it never runs on the strand.

void mode::injector_loop(std::stop_token st) {
    constexpr std::size_t kMaxLoggedSkips = 256;
    std::set<std::pair<std::string, inject_result>> logged_skips;
    while (!st.stop_requested()) {
        inject_tracker::sweep_batch batch;
        std::unordered_map<uint32_t, std::string> names;
        {
            std::unique_lock lock(inj_mu_);
            inj_cv_.wait(lock, st, [this] { return tracker_.dirty(); });
            if (st.stop_requested()) return;
            batch = tracker_.take_wanted();
            names = wanted_names_;
        }
        std::set<key> live(batch.wanted.begin(), batch.wanted.end());
        bool changed = false;
        for (const auto& k : batch.wanted) {
            if (st.stop_requested()) return;
            {
                std::lock_guard lock(inj_mu_);
                if (tracker_.is_done(k)) continue;
            }
            const auto nit = names.find(k.first);
            const std::string proc_name =
                (nit != names.end() && !nit->second.empty()) ? nit->second : std::string("?");
            DWORD last_err = 0;
            const auto r = inject_into(k.first, dll_path_, dll32_path_, &last_err);
            if (r == inject_result::exited) {
                PC_LOG_DEBUG("[HOOK] PID {} ({}) exited before injection", k.first, proc_name);
                continue;
            }
            const auto status = [](inject_result res) noexcept {
                switch (res) {
                case inject_result::ok:          return inject_status::injected;
                case inject_result::exited:      return inject_status::pending;
                case inject_result::wow64:       return inject_status::wow64;
                case inject_result::restricted:  return inject_status::restricted;
                case inject_result::signed_only: return inject_status::signed_only;
                case inject_result::open_failed: return inject_status::open_failed;
                case inject_result::system_host: return inject_status::system_host;
                case inject_result::failed:      return inject_status::failed;
                }
                return inject_status::failed;
            }(r);
            {
                std::lock_guard lock(inj_mu_);
                tracker_.mark_swept(k, batch.gen, status);
            }
            changed = true;
            switch (r) {
            case inject_result::ok:
                n_inject_ok_.fetch_add(1);
                PC_LOG_INFO("[HOOK] injected PID {} ({})", k.first, proc_name);
                break;
            case inject_result::system_host:
                PC_LOG_DEBUG("[HOOK] skipping system console host PID {} ({})",
                             k.first, proc_name);
                break;
            case inject_result::wow64:
            case inject_result::restricted:
            case inject_result::signed_only: {
                n_inject_skip_.fetch_add(1);
                const std::pair<std::string, inject_result> skip_key{proc_name, r};
                const bool first_log =
                    !logged_skips.contains(skip_key) &&
                    logged_skips.size() < kMaxLoggedSkips &&
                    logged_skips.insert(skip_key).second;
                if (first_log) {
                    PC_LOG_INFO("[HOOK] PID {} ({}) not injected ({}): its connections stay direct",
                                k.first, proc_name, inject_result_name(r));
                } else {
                    PC_LOG_DEBUG("[HOOK] PID {} ({}) not injected ({}): its connections stay direct",
                                 k.first, proc_name, inject_result_name(r));
                }
                break;
            }
            default:
                n_inject_fail_.fetch_add(1);
                PC_LOG_WARN("[HOOK] injecting PID {} ({}) failed ({}, win32_error={})",
                            k.first, proc_name, inject_result_name(r), last_err);
                break;
            }
        }
        // Forget processes that exited or stopped being proxied (never pruning
        // children registered after this sweep snapshot was captured).
        {
            std::lock_guard lock(inj_mu_);
            if (tracker_.prune(live, batch.gen)) changed = true;
        }
        if (changed) notify_status_changed();
    }
}

void mode::notify_status_changed() {
    if (!running_ || !on_status_changed_) return;
    asio::post(strand_, [this] {
        if (running_ && on_status_changed_) on_status_changed_();
    });
}

status_map mode::status_snapshot() const {
    std::lock_guard lock(inj_mu_);
    return tracker_.snapshot_statuses();
}

nlohmann::json mode::stats() const {
    const auto f = flows_.snapshot();
    status_counts live_counts{};
    {
        std::lock_guard lock(inj_mu_);
        live_counts = tracker_.count_statuses();
    }
    return {
        {"relay_port", relay_port_v4()},
        {"relay_port_v6", relay_port_v6()},
        {"wow64_enabled", !dll32_path_.empty()},
        {"pipe_requests", pipe_ ? pipe_->requests() : 0},
        {"pipe_rejected", pipe_ ? pipe_->rejected() : 0},
        {"dns_pipe_requests", dns_pipe_ ? dns_pipe_->requests() : 0},
        {"dns_pipe_rejected", dns_pipe_ ? dns_pipe_->rejected() : 0},
        {"proxied", n_proxy_.load()},
        {"direct", n_direct_.load()},
        {"blocked", n_block_.load()},
        {"udp_proxied", n_udp_proxy_.load()},
        {"udp_direct", n_udp_direct_.load()},
        {"udp_blocked", n_udp_block_.load()},
        {"dns_resolve_proxied", n_dns_proxied_.load()},
        {"dns_resolve_bypass", n_dns_bypass_.load()},
        {"dns_resolve_direct", n_dns_direct_.load()},
        {"dns_resolve_failed", n_dns_failed_.load()},
        {"udp_relays_active", udp_relay_.active_relays()},
        {"udp_relays_max", udp_relay_.max_relays()},
        {"udp_relays_cap_rejected", udp_relay_.cap_rejected()},
        {"udp_packets_up", udp_relay_.packets_up()},
        {"udp_packets_down", udp_relay_.packets_down()},
        {"udp_packets_dropped", udp_relay_.packets_dropped()},
        {"udp_packets_filtered", udp_relay_.packets_filtered()},
        {"decision_timeouts", n_timeout_.load()},
        {"injected", n_inject_ok_.load()},
        {"inject_skipped", n_inject_skip_.load()},
        {"inject_failed", n_inject_fail_.load()},
        {"children_injected", n_child_inject_.load()},
        {"children_skipped", n_child_skip_.load()},
        {"relay_accepted", acceptor_v4_.accepted() + acceptor_v6_.accepted()},
        {"relay_unmatched", acceptor_v4_.unmatched() + acceptor_v6_.unmatched()},
        {"flows_pending", f.pending},
        {"flows_max", f.max_pending},
        {"flows_peak", f.peak},
        {"flows_rejected_cap", f.rejected_cap},
        {"flows_expired", f.expired},
        {"live_injected", live_counts.injected},
        {"skip_reasons", {
            {"wow64", live_counts.wow64},
            {"restricted", live_counts.restricted},
            {"signed_only", live_counts.signed_only},
            {"open_failed", live_counts.open_failed},
            {"failed", live_counts.failed},
        }},
    };
}

} // namespace clew::hook
