#pragma once

// Bidirectional relay using C++20 coroutines.
// Replaces thread-per-direction proxy_relay.hpp.
// Preserves TCP half-close; transport failures cancel both directions.
//
// 100 connections = 100 coroutines on io_context worker threads.
// Previous: 100 connections = 200 threads.

#ifndef ASIO_STANDALONE
#define ASIO_STANDALONE
#endif
#include <asio.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/use_awaitable.hpp>

#include <array>
#include <cstdint>
#include <format>
#include "core/log.hpp"
#include "core/utf8_utils.hpp"

#include "config/proxy_host.hpp"
#include "core/dns_resolver.hpp"
#include "core/ipv6_flow_table.hpp"
#include "core/port_tracker.hpp"
#include "proxy/proxy_group_table.hpp"
#include "proxy/tcp_dns_upstream.hpp"
#include "proxy/ipv6_egress.hpp"
#include "proxy/socks5_async.hpp"
#include "proxy/connection_health.hpp"
#include "proxy/session_limiter.hpp"

// Format host-byte-order IPv4 as dotted string
inline std::string ip_host_to_string(uint32_t ip) {
    return std::format("{}.{}.{}.{}",
                       (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                       (ip >> 8) & 0xFF,  ip & 0xFF);
}

// "1.2.3.4" or "[2001:db8::1]" (for logs).
inline std::string dest_to_string(const clew::socks5_dest& d) {
    if (!d.ipv6) return ip_host_to_string(d.v4_host);
    std::array<unsigned char, 16> b{};
    std::copy(d.v6.begin(), d.v6.end(), b.begin());
    return "[" + asio::ip::address_v6(b).to_string() + "]";
}

namespace clew {

using asio::ip::tcp;
using asio::experimental::awaitable_operators::operator&&;

// Unidirectional pipe: read from `from`, write to `to`.
// EOF is a half-close: the opposite direction may still have a response.
// A transport error is fatal: close both sockets to wake the other read.
struct RelayPipeResult {
    uint64_t bytes{};
    asio::error_code end;
};

enum class RelayPipeLogLevel : uint8_t { none, debug, warn };

[[nodiscard]] inline RelayPipeLogLevel classify_relay_pipe_error(
    const asio::error_code& ec, uint64_t transferred, bool peer_closing) noexcept
{
    if (!ec || ec == asio::error::eof || peer_closing ||
        ec == asio::error::operation_aborted) {
        return RelayPipeLogLevel::none;
    }
    if (transferred > 0 &&
        (ec == asio::error::connection_reset ||
         ec == asio::error::connection_aborted ||
         ec.value() == 64 ||
         ec.value() == 1236)) {
        return RelayPipeLogLevel::debug;
    }
    return RelayPipeLogLevel::warn;
}

inline asio::awaitable<RelayPipeResult>
pipe(tcp::socket& from, tcp::socket& to, uint16_t port, const char* direction,
     bool& peer_closing)
{
    std::array<char, 32 * 1024> buf{};
    uint64_t transferred = 0;
    try {
        for (;;) {
            auto n = co_await from.async_read_some(
                asio::buffer(buf), asio::use_awaitable);
            co_await asio::async_write(
                to, asio::buffer(buf, n), asio::use_awaitable);
            transferred += n;
        }
    } catch (const asio::system_error& e) {
        std::error_code ec;
        if (e.code() == asio::error::eof) {
            to.shutdown(tcp::socket::shutdown_send, ec);
        } else {
            const auto level = classify_relay_pipe_error(e.code(), transferred, peer_closing);
            peer_closing = true;
            if (level == RelayPipeLogLevel::warn) {
                PC_LOG_WARN("[RELAY] Transport lost port={} direction={} after {} bytes: {}",
                            port, direction, transferred, error_code_message_utf8(e.code()));
            } else if (level == RelayPipeLogLevel::debug) {
                PC_LOG_DEBUG("[RELAY] Peer reset port={} direction={} after {} bytes: {}",
                             port, direction, transferred, error_code_message_utf8(e.code()));
            }
            from.close(ec);
            to.close(ec);
        }
        co_return RelayPipeResult{transferred, e.code()};
    } catch (...) {
        std::error_code ec;
        peer_closing = true;
        from.close(ec);
        to.close(ec);
        throw;
    }
}

inline asio::awaitable<RelayPipeResult>
pipe(tcp::socket& from, tcp::socket& to, uint16_t port, const char* direction)
{
    bool peer_closing = false;
    co_return co_await pipe(from, to, port, direction, peer_closing);
}

// Connect to the group's SOCKS5 server, CONNECT to `dest`, relay both ways.
// `release` retires the flow's NAT state; called exactly once.
template <typename Release>
asio::awaitable<void>
relay_through_proxy(tcp::socket& client_sock, const ProxyGroupConfig& cfg, socks5_dest dest,
                    uint16_t src_port, Release release,
                    std::chrono::steady_clock::duration setup_timeout,
                    ipv6_egress* egress = nullptr, uint32_t group_id = 0,
                    session_limiter* limiter = nullptr,
                    DnsResolver* dns_resolver = nullptr)
{
    auto ex = co_await asio::this_coro::executor;

    // Per-process TCP:53 goes through the shared DnsResolver when wired
    // (v0.19 #1): handles bypass suffixes (direct TCP to orig_dest), TTL
    // cache, instant AAAA NODATA when ipv6.mode == block, SOCKS5 UDP+TCP
    // fallback, and fail-closed SERVFAIL.
    if (dest.port == 53 && dns_resolver) {
        try {
            co_await dns_resolver->serve_tcp_dns(client_sock, group_id, dest);
        } catch (const std::exception& e) {
            PC_LOG_WARN("[RELAY] TCP DNS error port={} ({}:53): {}",
                        src_port, dest_to_string(dest), ensure_utf8(e.what()));
        }
        release();
        PC_LOG_DEBUG("[RELAY] Closed DNS port={} ({}:53)", src_port, dest_to_string(dest));
        co_return;
    }

    // Legacy fallback (standalone harnesses without a DnsResolver): rewrite
    // TCP:53 destination to the configured DNS upstream (default 8.8.8.8:53).
    if (dest.port == 53) {
        const auto up = tcp_dns::current();
        const auto orig = dest_to_string(dest);
        dest = socks5_dest{};
        dest.v4_host = up.ip;
        dest.port = up.port;
        PC_LOG_DEBUG("[RELAY] DNS redirect port={} {}:53 -> {}:{}",
                     src_port, orig, ip_host_to_string(up.ip), up.port);
    }

    const auto dest_ip_str = dest_to_string(dest);
    const auto dest_port = dest.port;

    try {
        session_limiter::permit pending_permit;
        if (limiter) {
            pending_permit = limiter->try_acquire_pending();
            if (!pending_permit) {
                const auto n = limiter->stats().rejected_pending;
                if (n == 1 || n % 100 == 0) {
                    PC_LOG_WARN("[RELAY] Pending SOCKS5 handshake cap reached ({}), rejecting port={} (total={})",
                                limiter->max_pending(), src_port, n);
                }
                release();
                co_return;
            }
        }

        auto t0 = std::chrono::steady_clock::now();

        enable_tcp_keepalive(client_sock);
        tcp::resolver resolver{ex};
        tcp::socket proxy_sock{ex};
        auto t1 = t0;
        auto setup = [&]() -> asio::awaitable<void> {
            auto eps = co_await resolver.async_resolve(
                normalize_proxy_host(cfg.host), std::to_string(cfg.port),
                asio::use_awaitable);
            co_await asio::async_connect(proxy_sock, eps, asio::use_awaitable);
            enable_tcp_keepalive(proxy_sock);
            t1 = std::chrono::steady_clock::now();
            co_await socks5_handshake(proxy_sock, dest, socks5_credentials{cfg.user, cfg.password});
        };
        try {
            co_await with_setup_deadline(setup(), setup_timeout);
        } catch (const socks5_reply_error& e) {
            // IPv6 CONNECT refused for an IPv6 reason: learn it, so later
            // IPv6 flows of this group are blocked and fall back to IPv4.
            if (egress && dest.ipv6 && egress->report_failure(group_id, e.rep())) {
                PC_LOG_WARN("[RELAY] Group {} proxy cannot reach IPv6 ({}): blocking its IPv6 for {}s",
                            group_id, ipv6_egress::reply_name(e.rep()),
                            ipv6_egress::default_cooldown.count());
            }
            throw;
        }
        pending_permit.release();
        if (egress && dest.ipv6) egress->report_success(group_id);

        auto t2 = std::chrono::steady_clock::now();
        auto connect_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        auto handshake_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count();

        PC_LOG_INFO("[RELAY] OK port={} -> {}:{} (proxy connect={}ms, socks5={}ms)",
                     src_port, dest_ip_str, dest_port, connect_ms, handshake_ms);

        bool peer_closing = false;
        auto [up, down] = co_await (pipe(client_sock, proxy_sock, src_port, "up", peer_closing) &&
                                   pipe(proxy_sock, client_sock, src_port, "down", peer_closing));
        auto lifetime = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        PC_LOG_INFO("[RELAY] End port={} lifetime={}ms up={} down={} up_end={} down_end={}",
                    src_port, lifetime, up.bytes, down.bytes,
                    error_code_message_utf8(up.end), error_code_message_utf8(down.end));

    } catch (const std::exception& e) {
        PC_LOG_WARN("[RELAY] FAIL port={} -> {}:{} error: {}",
                     src_port, dest_ip_str, dest_port, ensure_utf8(e.what()));
    }

    // Retire the relay entry while preserving queued FIN/ACK translation.
    release();
    PC_LOG_DEBUG("[RELAY] Closed port={} ({}:{})", src_port, dest_ip_str, dest_port);
}

// Handle a single redirected IPv4 connection.
// Reads tracker entry, connects to SOCKS5 proxy, relays bidirectionally.
//
// Parameters:
//   client_sock:    accepted socket from local listener (redirected app connection)
//   tracker:        port tracker to lookup original destination
//   strand:         strand that owns tracker slot retirement
//   groups:         immutable, atomically swapped proxy group snapshot
//   setup_timeout:  total resolution/connect/handshake deadline
inline asio::awaitable<void>
handle_connection(tcp::socket client_sock,
                  PortTracker& tracker,
                  asio::strand<asio::io_context::executor_type>& strand,
                  const proxy_group_table& groups,
                  std::chrono::steady_clock::duration setup_timeout = std::chrono::seconds(10),
                  session_limiter* limiter = nullptr,
                  [[maybe_unused]] session_limiter::permit active_permit = {},
                  DnsResolver* dns_resolver = nullptr)
{
    std::error_code ep_ec;
    auto ep = client_sock.remote_endpoint(ep_ec);
    if (ep_ec) co_return;  // socket already closed
    const uint16_t src_port = ep.port();

    // Lookup tracker entry. The CONNECT timestamp identifies *this* flow: the
    // app may close, reuse the port and get a fresh decision before we tear
    // down, and the cleanup below must not wipe that newer flow's slot.
    auto taken = tracker.take(src_port);
    if (!taken) {
        PC_LOG_DEBUG("[RELAY] No tracker entry for port {}", src_port);
        co_return;
    }
    const TrackerEntry entry = taken->entry;
    const int64_t flow_ts = taken->connect_ts;

    // All tracker retirements happen on the strand (single writer for state
    // transitions out of a decided slot); the relay only asks for one.
    auto release_slot = [&tracker, &strand, src_port, flow_ts]() {
        asio::post(strand, [&tracker, src_port, flow_ts]() {
            tracker.retire_if(src_port, flow_ts);
        });
    };

    // Lock-free read of the current group snapshot (published whole by the
    // config observer; never mutated in place).
    const auto cfg_opt = groups.find(entry.group_id);
    if (!cfg_opt) {
        PC_LOG_WARN("[RELAY] Group {} not found for port {}", entry.group_id, src_port);
        release_slot();
        co_return;
    }

    socks5_dest dest;
    dest.v4_host = entry.remote_addr[0];
    dest.port = entry.remote_port;
    co_await relay_through_proxy(client_sock, *cfg_opt, dest, src_port, release_slot, setup_timeout,
                                 nullptr, entry.group_id, limiter, dns_resolver);
}

// Handle a single redirected IPv6 connection (ipv6.mode = proxy): the flow
// comes from the IPv6 flow table, the CONNECT carries ATYP 4.
inline asio::awaitable<void>
handle_connection_v6(tcp::socket client_sock,
                     ipv6_flow_table<>& flows,
                     const proxy_group_table& groups,
                     ipv6_egress* egress = nullptr,
                     std::chrono::steady_clock::duration setup_timeout = std::chrono::seconds(10),
                     session_limiter* limiter = nullptr,
                     [[maybe_unused]] session_limiter::permit active_permit = {},
                     DnsResolver* dns_resolver = nullptr)
{
    std::error_code ep_ec;
    auto ep = client_sock.remote_endpoint(ep_ec);
    if (ep_ec) co_return;
    const uint16_t src_port = ep.port();

    const auto flow = flows.take(src_port);
    if (!flow) {
        PC_LOG_DEBUG("[RELAY] No IPv6 flow for port {}", src_port);
        co_return;
    }
    const uint64_t flow_id = flow->id;
    auto release = [&flows, src_port, flow_id]() {
        flows.retire(src_port, flow_id, std::chrono::steady_clock::now());
    };

    const auto cfg_opt = groups.find(flow->group_id);
    if (!cfg_opt) {
        PC_LOG_WARN("[RELAY] Group {} not found for IPv6 port {}", flow->group_id, src_port);
        release();
        co_return;
    }

    socks5_dest dest;
    dest.ipv6 = true;
    dest.v6 = flow->remote;
    dest.port = flow->remote_port;
    co_await relay_through_proxy(client_sock, *cfg_opt, dest, src_port, release, setup_timeout,
                                 egress, flow->group_id, limiter, dns_resolver);
}

} // namespace clew
