#pragma once

// DnsResolver: shared async SOCKS5 DNS engine (v0.19 #1).
//
// Reused across:
//   - WinDivert per-process UDP:53 & TCP:53 interception (v0.19 #1)
//   - Hook-mode per-process UDP:53 & TCP:53 interception (v0.19 #1)
//   - Hook-mode getaddrinfo / GetAddrInfoW / GetAddrInfoExW resolution (v0.19 #2)
//   - WinDivert transparent Dnscache anti-pollution (v0.19 #3)
//
// Features:
//   - Thread-safe bypass suffix check (DnsPolicy: built-in LAN + user suffixes)
//   - Thread-safe bounded LRU TTL cache keyed by (group_id, qname, qtype, qclass)
//   - Instant empty NODATA reply for proxied AAAA queries when ipv6.mode == "block"
//   - Per-group persistent SOCKS5 UDP ASSOCIATE channel with automatic bounded
//     RFC 7766 TCP-over-SOCKS5 fallback (and cooldown when a proxy refuses UDP)
//   - Fail-closed SERVFAIL on upstream failure (callers for system Dnscache
//     inspect `action == DnsAction::failed` to fail-open to local DNS)
//   - Zero system network adapter mutations.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#define ASIO_STANDALONE
#include <asio.hpp>
#include <asio/as_tuple.hpp>
#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "config/proxy_host.hpp"
#include "core/dns_cache.hpp"
#include "core/dns_policy.hpp"
#include "core/dns_wire.hpp"
#include "core/log.hpp"
#include "proxy/proxy_group_table.hpp"
#include "proxy/socks5_async.hpp"
#include "proxy/socks5_auth.hpp"
#include "proxy/tcp_dns_upstream.hpp"
#include "udp/socks5_udp_codec.hpp"
#include "udp/socks5_udp_session.hpp"

namespace clew {

enum class DnsAction : uint8_t {
    bypass = 0,       // Matched built-in or user bypass suffix -> resolve direct
    cached,           // Answered from TTL DnsCache
    blocked_aaaa,     // Proxied AAAA query answered NODATA because ipv6.mode == block
    proxied_udp,      // Answered via SOCKS5 UDP ASSOCIATE
    proxied_tcp,      // Answered via SOCKS5 TCP CONNECT (RFC 7766)
    failed,           // Upstream failed or cap reached (wire carries SERVFAIL if valid query)
};

struct DnsResolveOptions {
    bool check_bypass{true};
    bool strip_aaaa_when_ipv6_blocked{true};
    bool for_udp{true};       // Enforce EDNS UDP response size limit (TC=1 if oversized)
    bool prefer_tcp{false};   // Skip SOCKS5 UDP and send directly over SOCKS5 TCP
};

struct DnsResolveResult {
    DnsAction action{DnsAction::failed};
    std::vector<uint8_t> wire;
};

struct DnsHostResult {
    DnsAction action{DnsAction::failed};
    uint8_t rcode{2};
    std::vector<uint32_t> ipv4_host;
    std::vector<std::array<uint8_t, 16>> ipv6;
    uint32_t ttl_sec{0};
};

struct DnsResolverStats {
    size_t   cache_entries{0};
    size_t   cache_capacity{0};
    size_t   cache_peak{0};
    uint64_t cache_hits{0};
    uint64_t cache_misses{0};
    uint64_t cache_evictions{0};

    uint64_t proxied_udp{0};
    uint64_t proxied_tcp{0};
    uint64_t bypassed{0};
    uint64_t blocked_aaaa{0};
    uint64_t failed{0};
    uint64_t tcp_fallbacks{0};

    size_t   pending{0};
    size_t   max_pending{1024};
    size_t   pending_peak{0};
    uint64_t dropped_pending_cap{0};

    size_t   tcp_active{0};
    size_t   max_tcp{64};
    size_t   tcp_peak{0};
    uint64_t dropped_tcp_cap{0};
};

class DnsResolver {
public:
    using clock = std::chrono::steady_clock;
    using tcp = asio::ip::tcp;
    using udp = asio::ip::udp;

    static constexpr size_t kMaxPending = 1024;
    static constexpr size_t kMaxTcp     = 64;
    static constexpr size_t kMaxGroups  = 64;
    static constexpr auto   kUdpTimeout = std::chrono::milliseconds(1500);
    static constexpr auto   kTcpTimeout = std::chrono::milliseconds(3000);
    static constexpr auto   kUdpDisableCooldown = std::chrono::seconds(60);

    DnsResolver(asio::io_context& ioc,
                const proxy_group_table& groups,
                const std::atomic<bool>* ipv6_block = nullptr,
                const std::atomic<bool>* ipv6_proxy = nullptr,
                size_t cache_capacity = 4096)
        : ioc_(ioc)
        , strand_(asio::make_strand(ioc))
        , groups_(groups)
        , ipv6_block_(ipv6_block)
        , ipv6_proxy_(ipv6_proxy)
        , cache_(cache_capacity)
    {}

    ~DnsResolver() { stop(); }

    DnsResolver(const DnsResolver&) = delete;
    DnsResolver& operator=(const DnsResolver&) = delete;

    void start() {
        running_.store(true, std::memory_order_release);
    }

    // Shutdown before ioc_.stop() + workers.join(). Idempotent.
    void stop() {
        if (!running_.exchange(false, std::memory_order_acq_rel)) return;
        asio::dispatch(strand_, [this] { shutdown_on_strand(); });
    }

    void set_bypass_suffixes(const std::vector<std::string>& suffixes) {
        policy_.set_bypass_suffixes(suffixes);
    }

    void set_bypass_hosts(const std::vector<std::string>& hosts) {
        policy_.set_bypass_hosts(hosts);
    }

    [[nodiscard]] bool is_bypassed(std::string_view qname) const {
        return policy_.is_bypassed(qname);
    }

    // Thread-safe synchronous bypass check that also updates resolver stats.
    [[nodiscard]] bool check_bypass_and_count(std::string_view qname) {
        if (!policy_.is_bypassed(qname)) return false;
        bypassed_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    [[nodiscard]] bool is_ipv6_blocked_only() const noexcept {
        return ipv6_block_ && ipv6_block_->load(std::memory_order_relaxed) &&
               !(ipv6_proxy_ && ipv6_proxy_->load(std::memory_order_relaxed));
    }

    // Flush cached answers and drop group UDP sessions whose proxy endpoint
    // or credentials changed (called on config reload).
    void on_config_changed(bool clear_cache = true) {
        if (clear_cache) cache_.clear();
        asio::post(strand_, [this] {
            for (auto it = channels_.begin(); it != channels_.end(); ) {
                const auto latest = groups_.find(it->first);
                if (!latest || *latest != it->second->cfg) {
                    close_channel(*it->second);
                    it = channels_.erase(it);
                } else {
                    it->second->udp_disabled_until = clock::time_point{};
                    ++it;
                }
            }
        });
    }

    // Lock-free / mutex-only synchronous fast path (safe on any worker thread,
    // zero strand hops): handles malformed packets, bypass suffixes, blocked
    // AAAA, and TTL cache hits. Returns std::nullopt on cache miss.
    [[nodiscard]] std::optional<DnsResolveResult> try_resolve_fast(
        uint32_t group_id,
        std::span<const uint8_t> query,
        const DnsResolveOptions& opts = {}) {
        if (query.size() < 12 || query.size() > 65507 || (query[2] & 0x80)) {
            failed_.fetch_add(1, std::memory_order_relaxed);
            return DnsResolveResult{DnsAction::failed, {}};
        }
        const auto qinfo = dns_wire::parse_first_question(query);
        if (!qinfo) {
            failed_.fetch_add(1, std::memory_order_relaxed);
            return DnsResolveResult{DnsAction::failed, {}};
        }

        if (opts.check_bypass && policy_.is_bypassed(qinfo->qname)) {
            bypassed_.fetch_add(1, std::memory_order_relaxed);
            return DnsResolveResult{DnsAction::bypass, {}};
        }

        if (opts.strip_aaaa_when_ipv6_blocked &&
            qinfo->qtype == dns_wire::kTypeAAAA &&
            is_ipv6_blocked_only()) {
            blocked_aaaa_.fetch_add(1, std::memory_order_relaxed);
            return DnsResolveResult{
                DnsAction::blocked_aaaa,
                dns_wire::empty_response(query, /*rcode=*/0, /*tc=*/false),
            };
        }

        if (qinfo->qdcount == 1) {
            const uint16_t client_id = dns_wire::u16(query.data());
            const DnsCacheKey key{group_id, qinfo->qname, qinfo->qtype, qinfo->qclass};
            if (auto cached = cache_.lookup(key, client_id)) {
                if (opts.for_udp && cached->size() > dns_wire::udp_limit(query)) {
                    *cached = dns_wire::empty_response(
                        query, static_cast<uint8_t>((*cached)[3] & 0x0F), /*tc=*/true);
                }
                return DnsResolveResult{DnsAction::cached, std::move(*cached)};
            }
        }
        return std::nullopt;
    }

    // Asynchronous wire resolution: runs try_resolve_fast first (unless the
    // caller already checked it), then resolves upstream via `group_id`'s
    // SOCKS5 proxy on strand_ and invokes `on_done`.
    void resolve_wire_async(uint32_t group_id,
                            std::vector<uint8_t> query,
                            DnsResolveOptions opts,
                            std::function<void(DnsResolveResult)> on_done,
                            bool skip_fast_path = false) {
        if (!on_done) return;
        if (!skip_fast_path) {
            if (auto fast = try_resolve_fast(group_id, query, opts)) {
                on_done(std::move(*fast));
                return;
            }
        }
        if (!running_.load(std::memory_order_acquire)) {
            failed_.fetch_add(1, std::memory_order_relaxed);
            auto sf = dns_wire::empty_response(query, /*rcode=*/2);
            on_done(DnsResolveResult{DnsAction::failed, std::move(sf)});
            return;
        }
        asio::post(strand_, [this, group_id, query = std::move(query), opts,
                             on_done = std::move(on_done)]() mutable {
            start_upstream_query(group_id, std::move(query), opts, std::move(on_done));
        });
    }

    // Coroutine wrapper around resolve_wire_async.
    asio::awaitable<DnsResolveResult> async_resolve_wire(
        uint32_t group_id,
        std::vector<uint8_t> query,
        DnsResolveOptions opts = {}) {
        if (auto fast = try_resolve_fast(group_id, query, opts)) {
            co_return std::move(*fast);
        }
        auto caller_ex = co_await asio::this_coro::executor;
        auto signal = std::make_shared<asio::steady_timer>(caller_ex, (clock::time_point::max)());
        auto holder = std::make_shared<DnsResolveResult>();
        auto done = std::make_shared<bool>(false);

        resolve_wire_async(group_id, std::move(query), opts,
            [caller_ex, signal, holder, done](DnsResolveResult res) mutable {
                asio::post(caller_ex, [signal, holder, done, res = std::move(res)]() mutable {
                    if (*done) return;
                    *done = true;
                    *holder = std::move(res);
                    signal->cancel();
                });
            });

        co_await signal->async_wait(asio::as_tuple(asio::use_awaitable));
        co_return std::move(*holder);
    }

    // High-level hostname resolver (A and/or AAAA) for Hook getaddrinfo (v0.19 #2).
    asio::awaitable<DnsHostResult> async_resolve_host(
        uint32_t group_id,
        std::string host,
        bool want_v4 = true,
        bool want_v6 = true,
        bool check_bypass = true) {
        DnsHostResult out;
        if (check_bypass && check_bypass_and_count(host)) {
            out.action = DnsAction::bypass;
            out.rcode = 0;
            co_return out;
        }

        std::vector<uint8_t> q4 = want_v4 ? dns_wire::build_query(host, dns_wire::kTypeA, 0x1234)
                                          : std::vector<uint8_t>{};
        std::vector<uint8_t> q6 = want_v6 ? dns_wire::build_query(host, dns_wire::kTypeAAAA, 0x1235)
                                          : std::vector<uint8_t>{};
        if (q4.empty() && q6.empty()) {
            out.action = DnsAction::failed;
            out.rcode = 1;  // FORMERR (invalid domain name)
            co_return out;
        }

        DnsResolveOptions opts;
        opts.check_bypass = false;  // already checked above
        opts.for_udp = false;

        bool real_ok = false;
        bool saw_blocked_aaaa = false;
        uint32_t min_ttl = 0;
        auto merge = [&](const DnsResolveResult& r) {
            if (r.action == DnsAction::failed) return;
            if (r.action == DnsAction::blocked_aaaa) {
                saw_blocked_aaaa = true;
                return;
            }
            const auto parsed = dns_wire::extract_ips(r.wire);
            if (!parsed) return;
            if (!real_ok) {
                real_ok = true;
                out.action = r.action;
                out.rcode = parsed->rcode;
            } else if (parsed->rcode == 0) {
                out.rcode = 0;
            }
            for (uint32_t ip : parsed->ipv4_host) {
                if (std::find(out.ipv4_host.begin(), out.ipv4_host.end(), ip) == out.ipv4_host.end())
                    out.ipv4_host.push_back(ip);
            }
            for (const auto& ip6 : parsed->ipv6) {
                if (std::find(out.ipv6.begin(), out.ipv6.end(), ip6) == out.ipv6.end())
                    out.ipv6.push_back(ip6);
            }
            if (parsed->ttl_sec > 0) {
                min_ttl = min_ttl == 0 ? parsed->ttl_sec : (std::min)(min_ttl, parsed->ttl_sec);
            }
        };

        if (!q4.empty() && !q6.empty()) {
            using asio::experimental::awaitable_operators::operator&&;
            auto [r4, r6] = co_await (
                async_resolve_wire(group_id, std::move(q4), opts) &&
                async_resolve_wire(group_id, std::move(q6), opts));
            merge(r4);
            merge(r6);
        } else if (!q4.empty()) {
            merge(co_await async_resolve_wire(group_id, std::move(q4), opts));
        } else {
            merge(co_await async_resolve_wire(group_id, std::move(q6), opts));
        }

        if (real_ok) {
            out.ttl_sec = min_ttl;
        } else if (!want_v4 && saw_blocked_aaaa) {
            out.action = DnsAction::blocked_aaaa;
            out.rcode = 0;
        } else {
            out.action = DnsAction::failed;
            out.rcode = 2;
        }
        co_return out;
    }

    // Direct UDP forwarder for bypassed DNS queries in Hook mode (ProxyClaw is
    // self_pid, so its own sockets always leave direct without interception).
    asio::awaitable<std::vector<uint8_t>> async_forward_udp_direct(
        bool ipv6, const uint8_t* dst_bytes, uint16_t dst_port,
        std::vector<uint8_t> query,
        std::chrono::milliseconds timeout = std::chrono::milliseconds(2000)) {
        auto ex = co_await asio::this_coro::executor;
        udp::socket sock(ex);
        asio::error_code ec;
        udp::endpoint target;
        if (ipv6) {
            std::array<unsigned char, 16> b{};
            std::memcpy(b.data(), dst_bytes, 16);
            target = udp::endpoint(asio::ip::address_v6(b), dst_port);
            sock.open(udp::v6(), ec);
        } else {
            uint32_t net = 0;
            std::memcpy(&net, dst_bytes, 4);
            target = udp::endpoint(asio::ip::address_v4(ntohl(net)), dst_port);
            sock.open(udp::v4(), ec);
        }
        if (ec) co_return std::vector<uint8_t>{};

        auto [send_ec, sent] = co_await sock.async_send_to(
            asio::buffer(query), target, asio::as_tuple(asio::use_awaitable));
        (void)sent;
        if (send_ec) co_return std::vector<uint8_t>{};

        using asio::experimental::awaitable_operators::operator||;
        std::vector<uint8_t> buf(65535);
        udp::endpoint from;
        asio::steady_timer timer(ex, timeout);
        auto res = co_await (
            sock.async_receive_from(asio::buffer(buf), from, asio::as_tuple(asio::use_awaitable)) ||
            timer.async_wait(asio::as_tuple(asio::use_awaitable)));
        sock.close(ec);
        if (res.index() == 0) {
            auto [recv_ec, n] = std::get<0>(res);
            if (!recv_ec && n >= 12) {
                buf.resize(n);
                if (dns_wire::matches(buf, query)) co_return buf;
            }
        }
        co_return std::vector<uint8_t>{};
    }

    // Serve an intercepted RFC 7766 TCP:53 client connection through the shared
    // DnsResolver (handles TTL cache, AAAA fast-path, bypass-suffix direct TCP,
    // and fail-closed SERVFAIL).
    asio::awaitable<void> serve_tcp_dns(
        tcp::socket& client_sock,
        uint32_t group_id,
        const socks5_dest& orig_dest) {
        auto ex = co_await asio::this_coro::executor;
        using asio::experimental::awaitable_operators::operator||;

        constexpr int kMaxQueriesPerConn = 64;
        for (int i = 0; i < kMaxQueriesPerConn && running_.load(std::memory_order_acquire); ++i) {
            std::array<uint8_t, 2> len_buf{};
            asio::steady_timer idle_timer(ex, std::chrono::seconds(10));
            auto hdr = co_await (
                asio::async_read(client_sock, asio::buffer(len_buf), asio::as_tuple(asio::use_awaitable)) ||
                idle_timer.async_wait(asio::as_tuple(asio::use_awaitable)));
            if (hdr.index() == 1) break;
            auto [hdr_ec, hdr_n] = std::get<0>(hdr);
            if (hdr_ec || hdr_n != 2) break;

            const uint16_t qlen = dns_wire::u16(len_buf.data());
            if (qlen < 12) break;

            std::vector<uint8_t> query(qlen);
            asio::steady_timer body_timer(ex, std::chrono::seconds(5));
            auto body = co_await (
                asio::async_read(client_sock, asio::buffer(query), asio::as_tuple(asio::use_awaitable)) ||
                body_timer.async_wait(asio::as_tuple(asio::use_awaitable)));
            if (body.index() == 1) break;
            auto [body_ec, body_n] = std::get<0>(body);
            if (body_ec || body_n != qlen) break;

            DnsResolveOptions opts;
            opts.check_bypass = true;
            opts.strip_aaaa_when_ipv6_blocked = true;
            opts.for_udp = false;

            auto resolved = co_await async_resolve_wire(group_id, query, opts);
            std::vector<uint8_t> reply;
            if (resolved.action == DnsAction::bypass) {
                reply = co_await forward_tcp_direct(orig_dest, query);
                if (reply.empty()) reply = dns_wire::empty_response(query, /*rcode=*/2);
            } else {
                reply = std::move(resolved.wire);
            }
            if (reply.size() < 12 || reply.size() > 65535) break;

            std::vector<uint8_t> framed(reply.size() + 2);
            framed[0] = static_cast<uint8_t>(reply.size() >> 8);
            framed[1] = static_cast<uint8_t>(reply.size());
            std::memcpy(framed.data() + 2, reply.data(), reply.size());
            auto [wr_ec, wr_n] = co_await asio::async_write(
                client_sock, asio::buffer(framed), asio::as_tuple(asio::use_awaitable));
            (void)wr_n;
            if (wr_ec) break;
        }
        std::error_code ec;
        client_sock.shutdown(tcp::socket::shutdown_both, ec);
        client_sock.close(ec);
    }

    [[nodiscard]] DnsResolverStats stats() const {
        const auto cs = cache_.stats();
        return {
            .cache_entries       = cs.entries,
            .cache_capacity      = cs.capacity,
            .cache_peak          = cs.peak,
            .cache_hits          = cs.hits,
            .cache_misses        = cs.misses,
            .cache_evictions     = cs.evictions,
            .proxied_udp         = proxied_udp_.load(std::memory_order_relaxed),
            .proxied_tcp         = proxied_tcp_.load(std::memory_order_relaxed),
            .bypassed            = bypassed_.load(std::memory_order_relaxed),
            .blocked_aaaa        = blocked_aaaa_.load(std::memory_order_relaxed),
            .failed              = failed_.load(std::memory_order_relaxed),
            .tcp_fallbacks       = tcp_fallbacks_.load(std::memory_order_relaxed),
            .pending             = pending_gauge_.load(std::memory_order_relaxed),
            .max_pending         = kMaxPending,
            .pending_peak        = pending_peak_.load(std::memory_order_relaxed),
            .dropped_pending_cap = dropped_pending_cap_.load(std::memory_order_relaxed),
            .tcp_active          = tcp_gauge_.load(std::memory_order_relaxed),
            .max_tcp             = kMaxTcp,
            .tcp_peak            = tcp_peak_.load(std::memory_order_relaxed),
            .dropped_tcp_cap     = dropped_tcp_cap_.load(std::memory_order_relaxed),
        };
    }

private:
    struct PendingQuery {
        uint16_t upstream_id{0};
        uint16_t client_id{0};
        uint32_t group_id{0};
        uint32_t upstream_ip_net{0};
        uint16_t upstream_port{53};
        ProxyGroupConfig proxy_cfg;
        DnsResolveOptions opts;
        std::optional<DnsCacheKey> cache_key;
        std::vector<uint8_t> client_query;
        std::vector<uint8_t> upstream_query;
        asio::steady_timer deadline;
        tcp::socket tcp_sock;
        tcp::resolver tcp_resolver;
        bool tcp_started{false};
        bool done{false};
        std::function<void(DnsResolveResult)> on_done;

        PendingQuery(asio::strand<asio::io_context::executor_type>& strand,
                     uint16_t up_id, uint32_t gid, uint32_t dns_net, uint16_t dns_port,
                     ProxyGroupConfig cfg, DnsResolveOptions o,
                     std::optional<DnsCacheKey> key,
                     std::vector<uint8_t> query,
                     std::function<void(DnsResolveResult)> cb)
            : upstream_id(up_id)
            , client_id(dns_wire::u16(query.data()))
            , group_id(gid)
            , upstream_ip_net(dns_net)
            , upstream_port(dns_port)
            , proxy_cfg(std::move(cfg))
            , opts(o)
            , cache_key(std::move(key))
            , client_query(std::move(query))
            , upstream_query(client_query)
            , deadline(strand)
            , tcp_sock(strand)
            , tcp_resolver(strand)
            , on_done(std::move(cb)) {
            dns_wire::set_id(upstream_query, up_id);
        }

        void cancel() {
            deadline.cancel();
            tcp_resolver.cancel();
            asio::error_code ec;
            tcp_sock.close(ec);
        }
    };

    struct GroupChannel {
        uint32_t group_id{0};
        ProxyGroupConfig cfg;
        std::shared_ptr<Socks5UdpSession> session;
        bool connecting{false};
        std::vector<std::shared_ptr<PendingQuery>> waiters;
        clock::time_point udp_disabled_until{};
        clock::time_point last_used{};
    };

    static void update_peak(std::atomic<size_t>& peak, size_t val) noexcept {
        size_t cur = peak.load(std::memory_order_relaxed);
        while (val > cur && !peak.compare_exchange_weak(cur, val, std::memory_order_relaxed)) {}
    }

    void sync_pending_gauge() noexcept {
        const size_t n = pending_.size();
        pending_gauge_.store(n, std::memory_order_relaxed);
        update_peak(pending_peak_, n);
    }

    void sync_tcp_gauge() noexcept {
        tcp_gauge_.store(tcp_active_, std::memory_order_relaxed);
        update_peak(tcp_peak_, tcp_active_);
    }

    std::optional<uint16_t> allocate_id() {
        const auto now = clock::now();
        const uint16_t first = static_cast<uint16_t>(rng_());
        for (size_t i = 0; i < 65536; ++i) {
            const uint16_t id = static_cast<uint16_t>(first + i);
            if (!pending_.contains(id) && reusable_after_[id] <= now) return id;
        }
        return std::nullopt;
    }

    void close_channel(GroupChannel& ch) {
        if (ch.session) {
            ch.session->close();
            ch.session.reset();
        }
        ch.connecting = false;
        auto waiters = std::move(ch.waiters);
        ch.waiters.clear();
        for (auto& q : waiters) {
            if (!q->done) begin_tcp(q);
        }
    }

    void shutdown_on_strand() {
        for (auto& [_, ch] : channels_) {
            if (ch->session) {
                ch->session->close();
                ch->session.reset();
            }
            ch->connecting = false;
            ch->waiters.clear();
        }
        channels_.clear();

        auto pending = std::move(pending_);
        pending_.clear();
        pending_gauge_.store(0, std::memory_order_relaxed);
        for (auto& [_, q] : pending) {
            if (q->done) continue;
            q->done = true;
            q->cancel();
            auto cb = std::move(q->on_done);
            if (cb) {
                cb(DnsResolveResult{DnsAction::failed, dns_wire::empty_response(q->client_query, 2)});
            }
        }
    }

    void complete_query(const std::shared_ptr<PendingQuery>& q, DnsAction action,
                        std::vector<uint8_t> response) {
        if (q->done) return;
        q->done = true;
        q->cancel();
        pending_.erase(q->upstream_id);
        sync_pending_gauge();
        reusable_after_[q->upstream_id] = clock::now() + std::chrono::seconds(10);

        if (action == DnsAction::proxied_udp || action == DnsAction::proxied_tcp) {
            if (q->cache_key) {
                const uint32_t ttl = dns_wire::extract_cache_ttl(response);
                if (ttl > 0) {
                    cache_.put(*q->cache_key, response, ttl);
                }
            }
            if (q->opts.for_udp && response.size() > dns_wire::udp_limit(q->client_query)) {
                response = dns_wire::empty_response(
                    q->client_query, static_cast<uint8_t>(response[3] & 0x0F), /*tc=*/true);
            }
            if (response.size() >= 2) {
                dns_wire::set_id(response, q->client_id);
            }
            if (action == DnsAction::proxied_udp) proxied_udp_.fetch_add(1, std::memory_order_relaxed);
            else                                  proxied_tcp_.fetch_add(1, std::memory_order_relaxed);
        } else {
            failed_.fetch_add(1, std::memory_order_relaxed);
            if (response.empty()) response = dns_wire::empty_response(q->client_query, /*rcode=*/2);
        }

        auto cb = std::move(q->on_done);
        if (cb) cb(DnsResolveResult{action, std::move(response)});
    }

    void fail_query(const std::shared_ptr<PendingQuery>& q) {
        complete_query(q, DnsAction::failed, dns_wire::empty_response(q->client_query, /*rcode=*/2));
    }

    std::shared_ptr<GroupChannel> get_or_create_channel(uint32_t group_id,
                                                        const ProxyGroupConfig& cfg) {
        const auto now = clock::now();
        if (auto it = channels_.find(group_id); it != channels_.end()) {
            if (it->second->cfg == cfg) {
                it->second->last_used = now;
                return it->second;
            }
            close_channel(*it->second);
            channels_.erase(it);
        }
        if (channels_.size() >= kMaxGroups) {
            // Evict least-recently-used channel.
            auto oldest = channels_.begin();
            for (auto it = channels_.begin(); it != channels_.end(); ++it) {
                if (it->second->last_used < oldest->second->last_used) oldest = it;
            }
            close_channel(*oldest->second);
            channels_.erase(oldest);
        }
        auto ch = std::make_shared<GroupChannel>();
        ch->group_id = group_id;
        ch->cfg = cfg;
        ch->last_used = now;
        channels_.emplace(group_id, ch);
        return ch;
    }

    void start_upstream_query(uint32_t group_id,
                              std::vector<uint8_t> query,
                              DnsResolveOptions opts,
                              std::function<void(DnsResolveResult)> on_done) {
        if (!running_.load(std::memory_order_acquire)) {
            failed_.fetch_add(1, std::memory_order_relaxed);
            on_done(DnsResolveResult{DnsAction::failed, dns_wire::empty_response(query, 2)});
            return;
        }
        const auto cfg = groups_.find(group_id);
        if (!cfg) {
            failed_.fetch_add(1, std::memory_order_relaxed);
            on_done(DnsResolveResult{DnsAction::failed, dns_wire::empty_response(query, 2)});
            return;
        }
        if (pending_.size() >= kMaxPending) {
            const auto n = dropped_pending_cap_.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1 || n % 100 == 0) {
                PC_LOG_WARN("[DNS-RES] Pending query cap reached ({}), returning SERVFAIL (total={})",
                            kMaxPending, n);
            }
            failed_.fetch_add(1, std::memory_order_relaxed);
            on_done(DnsResolveResult{DnsAction::failed, dns_wire::empty_response(query, 2)});
            return;
        }
        const auto id = allocate_id();
        if (!id) {
            dropped_pending_cap_.fetch_add(1, std::memory_order_relaxed);
            failed_.fetch_add(1, std::memory_order_relaxed);
            on_done(DnsResolveResult{DnsAction::failed, dns_wire::empty_response(query, 2)});
            return;
        }

        std::optional<DnsCacheKey> cache_key;
        if (const auto qinfo = dns_wire::parse_first_question(query); qinfo && qinfo->qdcount == 1) {
            cache_key = DnsCacheKey{group_id, qinfo->qname, qinfo->qtype, qinfo->qclass};
        }

        const auto ep = tcp_dns::current();
        const uint32_t dns_ip_net = htonl(ep.ip);
        const uint16_t dns_port = ep.port;

        auto q = std::make_shared<PendingQuery>(
            strand_, *id, group_id, dns_ip_net, dns_port, *cfg, opts,
            std::move(cache_key), std::move(query), std::move(on_done));
        pending_.emplace(*id, q);
        sync_pending_gauge();

        if (opts.prefer_tcp) {
            begin_tcp(q, /*is_fallback=*/false);
            return;
        }

        auto ch = get_or_create_channel(group_id, *cfg);
        if (ch->udp_disabled_until > clock::now()) {
            begin_tcp(q, /*is_fallback=*/false);
            return;
        }

        q->deadline.expires_after(kUdpTimeout);
        q->deadline.async_wait([this, q](asio::error_code ec) {
            if (!ec && !q->done) begin_tcp(q, /*is_fallback=*/true);
        });

        if (ch->session && ch->session->is_alive()) {
            send_via_udp(ch, q);
            return;
        }

        ch->waiters.push_back(q);
        if (!ch->connecting) {
            ch->connecting = true;
            asio::co_spawn(strand_, connect_udp_channel(ch), asio::detached);
        }
    }

    asio::awaitable<void> send_udp_coro(std::shared_ptr<Socks5UdpSession> sess,
                                        std::shared_ptr<PendingQuery> q,
                                        std::vector<uint8_t> frame) {
        const bool sent = co_await sess->async_send_udp(std::move(frame));
        if (!sent && !q->done) begin_tcp(q, /*is_fallback=*/true);
    }

    void send_via_udp(const std::shared_ptr<GroupChannel>& ch,
                      const std::shared_ptr<PendingQuery>& q) {
        if (!running_.load(std::memory_order_acquire) || q->done) return;
        auto sess = ch->session;
        if (!sess || !sess->is_alive()) {
            begin_tcp(q, /*is_fallback=*/true);
            return;
        }
        auto frame = socks5_udp::encode(
            q->upstream_ip_net, q->upstream_port,
            q->upstream_query.data(), q->upstream_query.size());
        asio::co_spawn(strand_, send_udp_coro(std::move(sess), q, std::move(frame)),
                       asio::detached);
    }

    asio::awaitable<void> connect_udp_channel(std::shared_ptr<GroupChannel> ch) {
        auto sess = std::make_shared<Socks5UdpSession>(
            ioc_, normalize_proxy_host(ch->cfg.host), ch->cfg.port,
            socks5_credentials{ch->cfg.user, ch->cfg.password});
        const bool ok = co_await sess->async_establish(kUdpTimeout);

        ch->connecting = false;
        auto waiters = std::move(ch->waiters);
        ch->waiters.clear();

        if (!running_.load(std::memory_order_acquire)) {
            sess->close();
            for (auto& q : waiters) fail_query(q);
            co_return;
        }

        auto it = channels_.find(ch->group_id);
        if (it == channels_.end() || it->second != ch) {
            sess->close();
            for (auto& q : waiters) {
                if (!q->done) begin_tcp(q, /*is_fallback=*/true);
            }
            co_return;
        }

        if (!ok) {
            sess->close();
            ch->udp_disabled_until = clock::now() + kUdpDisableCooldown;
            PC_LOG_DEBUG("[DNS-RES] Group {} SOCKS5 UDP ASSOCIATE unavailable; using TCP DNS for {}s",
                         ch->group_id, kUdpDisableCooldown.count());
            for (auto& q : waiters) {
                if (!q->done) begin_tcp(q, /*is_fallback=*/true);
            }
            co_return;
        }

        ch->session = sess;
        asio::co_spawn(strand_, udp_response_loop(ch, sess), asio::detached);
        for (auto& q : waiters) {
            if (!q->done) send_via_udp(ch, q);
        }
    }

    asio::awaitable<void> udp_response_loop(std::shared_ptr<GroupChannel> ch,
                                            std::shared_ptr<Socks5UdpSession> sess) {
        std::vector<uint8_t> buf(65535);
        while (running_.load(std::memory_order_acquire) && sess->is_alive()) {
            auto [n, ec] = co_await sess->async_recv_udp(buf.data(), buf.size());
            if (ec) {
                if (ec == asio::error::connection_reset ||
                    ec == asio::error::connection_refused) {
                    continue;
                }
                break;
            }
            const auto frame = socks5_udp::decode(buf.data(), n);
            if (!frame || frame->v6 || frame->data_len < 12) continue;
            const uint16_t rx_id = dns_wire::u16(frame->data);
            auto it = pending_.find(rx_id);
            if (it == pending_.end()) continue;
            auto q = it->second;
            if (q->group_id != ch->group_id ||
                frame->addr_net != q->upstream_ip_net ||
                frame->port_host != q->upstream_port) {
                continue;
            }
            std::span<const uint8_t> resp(frame->data, frame->data_len);
            if (!dns_wire::matches(resp, q->upstream_query)) continue;
            if (resp[2] & 0x02) {
                // TC=1 truncated UDP reply -> retry over TCP.
                begin_tcp(q, /*is_fallback=*/true);
                continue;
            }
            complete_query(q, DnsAction::proxied_udp, {resp.begin(), resp.end()});
        }
        if (ch->session == sess) {
            ch->session.reset();
        }
    }

    void begin_tcp(const std::shared_ptr<PendingQuery>& q, bool is_fallback = true) {
        if (!running_.load(std::memory_order_acquire) || q->done || q->tcp_started) return;
        if (tcp_active_ >= kMaxTcp) {
            const auto n = dropped_tcp_cap_.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1 || n % 100 == 0) {
                PC_LOG_WARN("[DNS-RES] TCP DNS cap reached ({}), returning SERVFAIL (total={})",
                            kMaxTcp, n);
            }
            fail_query(q);
            return;
        }
        q->tcp_started = true;
        if (is_fallback) tcp_fallbacks_.fetch_add(1, std::memory_order_relaxed);
        ++tcp_active_;
        sync_tcp_gauge();

        q->deadline.expires_after(kTcpTimeout);
        q->deadline.async_wait([this, q](asio::error_code ec) {
            if (!ec && !q->done) fail_query(q);
        });

        asio::co_spawn(strand_, tcp_query(q), [this, q](std::exception_ptr err) {
            if (tcp_active_ > 0) --tcp_active_;
            sync_tcp_gauge();
            if (err && !q->done) {
                fail_query(q);
            }
        });
    }

    asio::awaitable<void> tcp_query(std::shared_ptr<PendingQuery> q) {
        if (q->done) co_return;
        auto eps = co_await q->tcp_resolver.async_resolve(
            normalize_proxy_host(q->proxy_cfg.host), std::to_string(q->proxy_cfg.port),
            asio::use_awaitable);
        if (q->done) co_return;
        co_await asio::async_connect(q->tcp_sock, eps, asio::use_awaitable);
        if (q->done) co_return;

        socks5_dest dest;
        dest.ipv6 = false;
        dest.v4_host = ntohl(q->upstream_ip_net);
        dest.port = q->upstream_port;
        co_await socks5_handshake(q->tcp_sock, dest,
                                  socks5_credentials{q->proxy_cfg.user, q->proxy_cfg.password});
        if (q->done) co_return;

        std::vector<uint8_t> framed(q->upstream_query.size() + 2);
        framed[0] = static_cast<uint8_t>(q->upstream_query.size() >> 8);
        framed[1] = static_cast<uint8_t>(q->upstream_query.size());
        std::memcpy(framed.data() + 2, q->upstream_query.data(), q->upstream_query.size());
        co_await asio::async_write(q->tcp_sock, asio::buffer(framed), asio::use_awaitable);

        std::array<uint8_t, 2> len_buf{};
        co_await asio::async_read(q->tcp_sock, asio::buffer(len_buf), asio::use_awaitable);
        const uint16_t resp_len = dns_wire::u16(len_buf.data());
        if (resp_len < 12) throw std::runtime_error("short TCP DNS reply");

        std::vector<uint8_t> resp(resp_len);
        co_await asio::async_read(q->tcp_sock, asio::buffer(resp), asio::use_awaitable);
        if (q->done) co_return;
        if (!dns_wire::matches(resp, q->upstream_query) || (resp[2] & 0x02)) {
            throw std::runtime_error("invalid TCP DNS reply");
        }
        complete_query(q, DnsAction::proxied_tcp, std::move(resp));
    }

    asio::awaitable<std::vector<uint8_t>> forward_tcp_direct(
        const socks5_dest& dst, std::span<const uint8_t> query) {
        auto ex = co_await asio::this_coro::executor;
        using asio::experimental::awaitable_operators::operator||;

        tcp::socket sock(ex);
        tcp::endpoint ep;
        if (dst.ipv6) {
            std::array<unsigned char, 16> b{};
            std::copy(dst.v6.begin(), dst.v6.end(), b.begin());
            ep = tcp::endpoint(asio::ip::address_v6(b), dst.port);
        } else {
            ep = tcp::endpoint(asio::ip::address_v4(dst.v4_host), dst.port);
        }

        auto op = [&]() -> asio::awaitable<std::vector<uint8_t>> {
            try {
                co_await sock.async_connect(ep, asio::use_awaitable);
                std::vector<uint8_t> framed(query.size() + 2);
                framed[0] = static_cast<uint8_t>(query.size() >> 8);
                framed[1] = static_cast<uint8_t>(query.size());
                std::memcpy(framed.data() + 2, query.data(), query.size());
                co_await asio::async_write(sock, asio::buffer(framed), asio::use_awaitable);
                std::array<uint8_t, 2> len_buf{};
                co_await asio::async_read(sock, asio::buffer(len_buf), asio::use_awaitable);
                const uint16_t n = dns_wire::u16(len_buf.data());
                if (n < 12) co_return std::vector<uint8_t>{};
                std::vector<uint8_t> resp(n);
                co_await asio::async_read(sock, asio::buffer(resp), asio::use_awaitable);
                if (!dns_wire::matches(resp, query)) co_return std::vector<uint8_t>{};
                co_return resp;
            } catch (...) {
                co_return std::vector<uint8_t>{};
            }
        };

        asio::steady_timer timer(ex, std::chrono::seconds(5));
        auto r = co_await (op() || timer.async_wait(asio::as_tuple(asio::use_awaitable)));
        asio::error_code ec;
        sock.close(ec);
        if (r.index() == 0) co_return std::get<0>(r);
        co_return std::vector<uint8_t>{};
    }

    asio::io_context& ioc_;
    asio::strand<asio::io_context::executor_type> strand_;
    const proxy_group_table& groups_;
    const std::atomic<bool>* ipv6_block_;
    const std::atomic<bool>* ipv6_proxy_;

    DnsPolicy policy_;
    DnsCache  cache_;

    std::atomic<bool> running_{false};

    // strand_-owned
    std::random_device rng_;
    std::unordered_map<uint32_t, std::shared_ptr<GroupChannel>> channels_;
    std::unordered_map<uint16_t, std::shared_ptr<PendingQuery>> pending_;
    std::array<clock::time_point, 65536> reusable_after_{};
    size_t tcp_active_{0};

    // atomic telemetry
    std::atomic<uint64_t> proxied_udp_{0};
    std::atomic<uint64_t> proxied_tcp_{0};
    std::atomic<uint64_t> bypassed_{0};
    std::atomic<uint64_t> blocked_aaaa_{0};
    std::atomic<uint64_t> failed_{0};
    std::atomic<uint64_t> tcp_fallbacks_{0};
    std::atomic<size_t>   pending_gauge_{0};
    std::atomic<size_t>   pending_peak_{0};
    std::atomic<uint64_t> dropped_pending_cap_{0};
    std::atomic<size_t>   tcp_gauge_{0};
    std::atomic<size_t>   tcp_peak_{0};
    std::atomic<uint64_t> dropped_tcp_cap_{0};
};

} // namespace clew
