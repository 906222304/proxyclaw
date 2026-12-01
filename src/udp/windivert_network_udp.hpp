#pragma once

// WinDivert NETWORK layer for UDP: intercept + hand off + inject.
// Independent from TCP NETWORK layer — separate handle, filter, workers.
//
// Forward path (app -> relay):
//   Outbound UDP from a tracked port that the policy proxies is consumed here:
//   its payload and its own destination go to the relay (UdpOutboundSink) and
//   the original packet is not re-injected. Carrying the destination with each
//   datagram keeps a socket that talks to several peers correct.
//   UdpSessionTable keeps the app-side metadata (address, interface, last
//   destination for the UI) the relay needs to inject replies.
//
// First packet: a datagram from a port with no decision yet (its BIND event
// has not been handled on the strand) is parked, not sent direct. release()
// sends it once the SOCKET layer decides; a watchdog sends it direct after
// the deadline and pins the port direct (udp_first_packet.hpp).
//
// Reply injection is done by the relay via the shared handle (WinDivertSend).
// This class exposes handle() for that purpose.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windivert.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <span>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <cstring>
#include "proxy/ipv6_egress.hpp"
#include "core/decision_log.hpp"
#include "core/dns_resolver.hpp"
#include "core/log.hpp"
#include "core/ip_family.hpp"
#include "core/system_dns_observer.hpp"

#include "rules/policy_table.hpp"
#include "udp/udp_port_tracker.hpp"
#include "udp/udp_first_packet.hpp"
#include "udp/udp_flow.hpp"
#include "udp/udp_session_table.hpp"

namespace clew {

class windivert_network_udp {
public:
    static constexpr int64_t kSystemDnsFallbackCooldownMs = 5000;

    // park_deadline 0 disables first-packet parking (pre-v0.11 behavior).
    windivert_network_udp(UdpPortTracker& tracker,
                          UdpSessionTable& session_table,
                          const PolicyPublisher& policies,
                          std::chrono::milliseconds park_deadline = std::chrono::milliseconds{20},
                          UdpParkingLimits park_limits = {})
        : tracker_(tracker)
        , session_table_(session_table)
        , policies_(policies)
        , park_deadline_(park_deadline)
        , parker_(park_limits)
        , release_policies_(policies)
    {}

    ~windivert_network_udp() { close(); }

    bool open() {
        // IPv4 and IPv6. A proxied port's IPv6 datagrams follow ipv6.mode:
        // proxy hands them to the relay (SOCKS5 ATYP 4), block drops them so
        // the application falls back to IPv4 (QUIC to TCP), direct passes.
        const char* filter = "udp and outbound and !loopback";

        handle_ = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);
        if (handle_ == INVALID_HANDLE_VALUE) {
            PC_LOG_ERROR("[WD-NET-UDP] Open failed: {}", GetLastError());
            return false;
        }

        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_TIME, 2000);
        WinDivertSetParam(handle_, WINDIVERT_PARAM_QUEUE_SIZE, 16 * 1024 * 1024);
        inject_open_.store(true, std::memory_order_release);

        PC_LOG_INFO("[WD-NET-UDP] Opened (filter: {})", filter);
        return true;
    }

    void start(int num_workers = 2) {
        running_ = true;
        for (int i = 0; i < num_workers; i++) {
            workers_.emplace_back([this](std::stop_token st) {
                worker_loop(st);
            });
        }
        if (park_deadline_.count() > 0) {
            watchdog_ = std::jthread([this](std::stop_token st) { watchdog_loop(st); });
        }
        PC_LOG_INFO("[WD-NET-UDP] {} workers started (first-packet parking {})", num_workers,
                    park_deadline_.count() > 0 ? std::to_string(park_deadline_.count()) + " ms" : std::string("off"));
    }

    // Shutdown phase 1: WinDivertShutdown(RECV), join the workers (they drain
    // the queue and exit on ERROR_NO_DATA), then stop the park watchdog. The
    // handle stays open for sends (watchdog / strand release() / UdpRelay
    // reply injection) until close(). Idempotent.
    void stop_workers() {
        if (workers_stopped_) return;
        workers_stopped_ = true;
        if (handle_ != INVALID_HANDLE_VALUE && !workers_.empty()) {
            if (!WinDivertShutdown(handle_, WINDIVERT_SHUTDOWN_RECV)) {
                PC_LOG_ERROR("[WD-NET-UDP] WinDivertShutdown failed: {}", GetLastError());
                running_ = false;
                inject_open_.store(false, std::memory_order_release);
                for (auto& w : workers_) w.request_stop();
                WinDivertClose(handle_);
                handle_ = INVALID_HANDLE_VALUE;
            }
        }
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
        workers_.clear();
        running_ = false;
        if (watchdog_.joinable()) { watchdog_.request_stop(); watchdog_.join(); }
    }

    // Shutdown phase 2: close the handle, after every sender (relay, strand)
    // has stopped, i.e. after the io_context workers are joined.
    void close() {
        if (closed_) return;
        closed_ = true;
        stop_workers();
        inject_open_.store(false, std::memory_order_release);
        if (handle_ != INVALID_HANDLE_VALUE) {
            WinDivertClose(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        PC_LOG_INFO("[WD-NET-UDP] Closed (handed off={}, dropped={}, passed={}, parked={}, "
                    "released by decision={}, by watchdog={}, park full={})",
                     handoff_count_.load(), drop_count_.load(), pass_count_.load(),
                     park_count_.load(), released_decision_.load(), released_watchdog_.load(),
                     park_full_.load());
    }

    // Per-connection decision record: a port the park watchdog pins direct
    // is recorded as `watchdog`. Set before start().
    void set_decision_log(DecisionLog* log) { decisions_ = log; }

    // ipv6.mode flags (runtime). Unset: IPv6 always passes. proxy only
    // counts while block is set too (ipv6_blocks() is true for proxy).
    void set_ipv6_block(const std::atomic<bool>* block) { ipv6_block_ = block; }
    void set_ipv6_proxy(const std::atomic<bool>* proxy) { ipv6_proxy_ = proxy; }
    void set_ipv6_egress(ipv6_egress* egress) { ipv6_egress_ = egress; }
    uint64_t ipv6_blocked_count() const { return ipv6_blocked_.load(std::memory_order_relaxed); }
    uint64_t ipv6_proxied_count() const { return ipv6_proxied_.load(std::memory_order_relaxed); }

    // Shared DNS resolver for per-process UDP:53 interception (v0.19 #1).
    void set_dns_resolver(DnsResolver* resolver) {
        dns_resolver_.store(resolver, std::memory_order_release);
    }

    // Transparent system DNS (v0.19 #3): intercept Dnscache UDP:53 with
    // automatic fail-open to local DNS when the upstream proxy is down.
    void set_system_dns(bool enabled, SystemDnsObserver* observer = nullptr) {
        system_dns_observer_.store(observer, std::memory_order_release);
        system_dns_enabled_.store(enabled, std::memory_order_release);
        system_dns_fallback_until_ms_.store(0, std::memory_order_release);
    }

    void reset_system_dns_fallback() {
        system_dns_fallback_until_ms_.store(0, std::memory_order_release);
    }

    // Expose handle for reply injection from relay
    HANDLE handle() const { return handle_; }

    // Set before start(); cleared (nullptr) to stop handing off. While unset,
    // proxied datagrams are dropped rather than leaked direct.
    void set_sink(UdpOutboundSink* sink) { sink_.store(sink, std::memory_order_release); }

    // Called on the strand right after the SOCKET layer stored a decision for
    // `port` (or cleared it on CLOSE): sends what was parked for it.
    void release(uint16_t port) {
        if (park_deadline_.count() == 0) return;
        auto packets = parker_.take(port);
        if (packets.empty()) return;
        released_decision_.fetch_add(packets.size(), std::memory_order_relaxed);
        for (auto& p : packets) dispatch_decided(release_policies_, p);
    }

    uint64_t park_count() const { return park_count_.load(std::memory_order_relaxed); }
    uint64_t released_by_decision() const { return released_decision_.load(std::memory_order_relaxed); }
    uint64_t released_by_watchdog() const { return released_watchdog_.load(std::memory_order_relaxed); }
    uint64_t park_full() const { return park_full_.load(std::memory_order_relaxed); }
    uint64_t handoff_count() const { return handoff_count_.load(std::memory_order_relaxed); }
    uint64_t drop_count() const { return drop_count_.load(std::memory_order_relaxed); }
    uint64_t pass_count() const { return pass_count_.load(std::memory_order_relaxed); }

private:
    static int64_t steady_now_ms() noexcept {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    UdpPortTracker& tracker_;
    UdpSessionTable& session_table_;
    const PolicyPublisher& policies_;

    HANDLE handle_{INVALID_HANDLE_VALUE};
    bool closed_{false};
    bool workers_stopped_{false};
    std::atomic<bool> running_{false};
    std::atomic<bool> inject_open_{false};
    std::vector<std::jthread> workers_;

    std::atomic<UdpOutboundSink*> sink_{nullptr};
    std::atomic<DnsResolver*> dns_resolver_{nullptr};
    std::atomic<bool> system_dns_enabled_{false};
    std::atomic<SystemDnsObserver*> system_dns_observer_{nullptr};
    std::atomic<int64_t> system_dns_fallback_until_ms_{0};
    std::atomic<uint16_t> dns_ip_id_{1};
    DecisionLog* decisions_{nullptr};
    const std::atomic<bool>* ipv6_block_{nullptr};
    const std::atomic<bool>* ipv6_proxy_{nullptr};
    ipv6_egress* ipv6_egress_{nullptr};
    std::atomic<uint64_t> ipv6_blocked_{0};
    std::atomic<uint64_t> ipv6_proxied_{0};
    std::atomic<uint64_t> handoff_count_{0};
    std::atomic<uint64_t> drop_count_{0};
    std::atomic<uint64_t> pass_count_{0};
    std::atomic<uint64_t> park_count_{0};
    std::atomic<uint64_t> released_decision_{0};
    std::atomic<uint64_t> released_watchdog_{0};
    std::atomic<uint64_t> park_full_{0};

    struct parked_packet {
        std::vector<uint8_t> bytes;
        WINDIVERT_ADDRESS    addr{};
    };
    std::chrono::milliseconds park_deadline_;
    udp_first_packet_parker<parked_packet> parker_;
    PolicyReader release_policies_;   // strand only (release())
    std::jthread watchdog_;

    void send_direct(const uint8_t* pkt, UINT len, const WINDIVERT_ADDRESS& addr) {
        if (!inject_open_.load(std::memory_order_acquire) || handle_ == INVALID_HANDLE_VALUE) return;
        WinDivertSend(handle_, pkt, len, nullptr, &addr);
        pass_count_.fetch_add(1, std::memory_order_relaxed);
    }

    void inject_dns_reply4(uint32_t src_addr_net, uint16_t src_port_net,
                           uint32_t dst_addr_net, uint16_t dst_port_net,
                           UINT32 ifidx, UINT32 subifidx,
                           std::span<const uint8_t> payload) {
        if (!inject_open_.load(std::memory_order_acquire) || handle_ == INVALID_HANDLE_VALUE) return;
        if (payload.empty() || payload.size() > 0xFFFFu - 28u) return;

        const size_t pkt_size = 20 + 8 + payload.size();
        std::vector<uint8_t> pkt(pkt_size, 0);

        auto* ip = reinterpret_cast<WINDIVERT_IPHDR*>(pkt.data());
        ip->Version   = 4;
        ip->HdrLength = 5;
        ip->Length    = htons(static_cast<uint16_t>(pkt_size));
        ip->Id        = htons(dns_ip_id_.fetch_add(1, std::memory_order_relaxed));
        ip->TTL       = 64;
        ip->Protocol  = 17; // UDP
        ip->SrcAddr   = src_addr_net;
        ip->DstAddr   = dst_addr_net;

        auto* uh = reinterpret_cast<WINDIVERT_UDPHDR*>(pkt.data() + 20);
        uh->SrcPort = src_port_net;
        uh->DstPort = dst_port_net;
        uh->Length  = htons(static_cast<uint16_t>(8 + payload.size()));

        std::memcpy(pkt.data() + 28, payload.data(), payload.size());

        WINDIVERT_ADDRESS wd_addr{};
        wd_addr.Outbound = FALSE;
        wd_addr.Network.IfIdx = ifidx;
        wd_addr.Network.SubIfIdx = subifidx;

        WinDivertHelperCalcChecksums(pkt.data(), static_cast<UINT>(pkt_size), &wd_addr, 0);
        if (!WinDivertSend(handle_, pkt.data(), static_cast<UINT>(pkt_size), nullptr, &wd_addr)) {
            PC_LOG_WARN("[WD-NET-UDP] DNS reply inject failed: {}", GetLastError());
        }
    }

    void inject_dns_reply6(const std::array<uint8_t, 16>& src_addr6, uint16_t src_port_host,
                           const std::array<uint8_t, 16>& dst_addr6, uint16_t dst_port_host,
                           UINT32 ifidx, UINT32 subifidx,
                           std::span<const uint8_t> payload) {
        if (!inject_open_.load(std::memory_order_acquire) || handle_ == INVALID_HANDLE_VALUE) return;
        if (payload.empty() || payload.size() > 0xFFFFu - 8u) return;

        const size_t pkt_size = 40 + 8 + payload.size();
        std::vector<uint8_t> pkt(pkt_size, 0);
        const uint16_t plen = static_cast<uint16_t>(8 + payload.size());
        pkt[0] = 0x60;                       // version 6
        pkt[4] = static_cast<uint8_t>(plen >> 8);
        pkt[5] = static_cast<uint8_t>(plen & 0xFF);
        pkt[6] = 17;                         // next header: UDP
        pkt[7] = 64;                         // hop limit
        std::memcpy(pkt.data() + 8,  src_addr6.data(), 16);
        std::memcpy(pkt.data() + 24, dst_addr6.data(), 16);

        auto* uh = reinterpret_cast<WINDIVERT_UDPHDR*>(pkt.data() + 40);
        uh->SrcPort = htons(src_port_host);
        uh->DstPort = htons(dst_port_host);
        uh->Length  = htons(plen);
        std::memcpy(pkt.data() + 48, payload.data(), payload.size());

        WINDIVERT_ADDRESS wd_addr{};
        wd_addr.Outbound = FALSE;
        wd_addr.IPv6 = TRUE;
        wd_addr.Network.IfIdx = ifidx;
        wd_addr.Network.SubIfIdx = subifidx;

        WinDivertHelperCalcChecksums(pkt.data(), static_cast<UINT>(pkt_size), &wd_addr, 0);
        if (!WinDivertSend(handle_, pkt.data(), static_cast<UINT>(pkt_size), nullptr, &wd_addr)) {
            PC_LOG_WARN("[WD-NET-UDP] IPv6 DNS reply inject failed: {}", GetLastError());
        }
    }

    void handle_dns_v4(DnsResolver* resolver, const UdpTrackerEntry& te,
                       const uint8_t* pkt_buf, UINT pkt_len,
                       const WINDIVERT_ADDRESS& addr,
                       const WINDIVERT_IPHDR& ip, const WINDIVERT_UDPHDR& udp,
                       const void* payload, UINT payload_len,
                       bool system_dns = false) {
        if (!payload || payload_len < 12) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        std::span<const uint8_t> query(static_cast<const uint8_t*>(payload), payload_len);
        DnsResolveOptions opts;
        opts.check_bypass = true;
        // Never strip AAAA for system-wide Dnscache (unproxied apps may need IPv6).
        opts.strip_aaaa_when_ipv6_blocked = !system_dns;
        opts.for_udp = true;

        const uint32_t orig_dst_net      = ip.DstAddr;
        const uint32_t app_src_net       = ip.SrcAddr;
        const uint16_t orig_dst_port_net = udp.DstPort;
        const uint16_t app_src_port_net  = udp.SrcPort;
        const UINT32   ifidx             = addr.Network.IfIdx;
        const UINT32   subifidx          = addr.Network.SubIfIdx;
        auto* obs = system_dns ? system_dns_observer_.load(std::memory_order_acquire) : nullptr;

        if (auto fast = resolver->try_resolve_fast(te.group_id, query, opts)) {
            if (fast->action == DnsAction::bypass) {
                if (obs) obs->on_system_dns_bypassed();
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
            if (system_dns && fast->action == DnsAction::failed) {
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
            if (obs && fast->action == DnsAction::cached) obs->on_system_dns_cache_hit();
            handoff_count_.fetch_add(1, std::memory_order_relaxed);
            if (!fast->wire.empty()) {
                inject_dns_reply4(orig_dst_net, orig_dst_port_net,
                                  app_src_net, app_src_port_net,
                                  ifidx, subifidx, fast->wire);
            }
            return;
        }

        if (system_dns) {
            const int64_t until = system_dns_fallback_until_ms_.load(std::memory_order_acquire);
            if (until > 0 && steady_now_ms() < until) {
                if (obs) obs->on_system_dns_fallback();
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
        }

        handoff_count_.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> qvec(query.begin(), query.end());
        std::vector<uint8_t> orig_pkt(pkt_buf, pkt_buf + pkt_len);
        resolver->resolve_wire_async(
            te.group_id, std::move(qvec), opts,
            [this, orig_pkt = std::move(orig_pkt), addr,
             orig_dst_net, orig_dst_port_net, app_src_net, app_src_port_net,
             ifidx, subifidx, system_dns](DnsResolveResult res) {
                auto* cb_obs = system_dns
                    ? system_dns_observer_.load(std::memory_order_acquire)
                    : nullptr;
                if (res.action == DnsAction::bypass) {
                    if (cb_obs) cb_obs->on_system_dns_bypassed();
                    send_direct(orig_pkt.data(), static_cast<UINT>(orig_pkt.size()), addr);
                    return;
                }
                if (system_dns && res.action == DnsAction::failed) {
                    system_dns_fallback_until_ms_.store(
                        steady_now_ms() + kSystemDnsFallbackCooldownMs,
                        std::memory_order_release);
                    if (cb_obs) cb_obs->on_system_dns_fallback();
                    send_direct(orig_pkt.data(), static_cast<UINT>(orig_pkt.size()), addr);
                    return;
                }
                if (system_dns) {
                    system_dns_fallback_until_ms_.store(0, std::memory_order_release);
                    if (cb_obs) {
                        if (res.action == DnsAction::cached) cb_obs->on_system_dns_cache_hit();
                        else cb_obs->on_system_dns_proxied();
                    }
                }
                if (!res.wire.empty()) {
                    inject_dns_reply4(orig_dst_net, orig_dst_port_net,
                                      app_src_net, app_src_port_net,
                                      ifidx, subifidx, res.wire);
                }
            },
            /*skip_fast_path=*/true);
    }

    void handle_dns_v6(DnsResolver* resolver, const UdpTrackerEntry& te,
                       const uint8_t* pkt_buf, UINT pkt_len,
                       const WINDIVERT_ADDRESS& addr,
                       const WINDIVERT_IPV6HDR& ip6,
                       uint16_t src_port, uint16_t dest_port,
                       const void* payload, UINT payload_len,
                       bool system_dns = false) {
        if (!payload || payload_len < 12) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        std::span<const uint8_t> query(static_cast<const uint8_t*>(payload), payload_len);
        DnsResolveOptions opts;
        opts.check_bypass = true;
        opts.strip_aaaa_when_ipv6_blocked = !system_dns;
        opts.for_udp = true;

        std::array<uint8_t, 16> orig_dst6{};
        std::array<uint8_t, 16> app_src6{};
        std::memcpy(orig_dst6.data(), ip6.DstAddr, 16);
        std::memcpy(app_src6.data(),  ip6.SrcAddr, 16);
        const UINT32 ifidx    = addr.Network.IfIdx;
        const UINT32 subifidx = addr.Network.SubIfIdx;
        auto* obs = system_dns ? system_dns_observer_.load(std::memory_order_acquire) : nullptr;

        if (auto fast = resolver->try_resolve_fast(te.group_id, query, opts)) {
            if (fast->action == DnsAction::bypass) {
                if (obs) obs->on_system_dns_bypassed();
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
            if (system_dns && fast->action == DnsAction::failed) {
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
            if (obs && fast->action == DnsAction::cached) obs->on_system_dns_cache_hit();
            handoff_count_.fetch_add(1, std::memory_order_relaxed);
            if (!fast->wire.empty()) {
                inject_dns_reply6(orig_dst6, dest_port, app_src6, src_port,
                                  ifidx, subifidx, fast->wire);
            }
            return;
        }

        if (system_dns) {
            const int64_t until = system_dns_fallback_until_ms_.load(std::memory_order_acquire);
            if (until > 0 && steady_now_ms() < until) {
                if (obs) obs->on_system_dns_fallback();
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
        }

        handoff_count_.fetch_add(1, std::memory_order_relaxed);
        std::vector<uint8_t> qvec(query.begin(), query.end());
        std::vector<uint8_t> orig_pkt(pkt_buf, pkt_buf + pkt_len);
        resolver->resolve_wire_async(
            te.group_id, std::move(qvec), opts,
            [this, orig_pkt = std::move(orig_pkt), addr,
             orig_dst6, dest_port, app_src6, src_port,
             ifidx, subifidx, system_dns](DnsResolveResult res) {
                auto* cb_obs = system_dns
                    ? system_dns_observer_.load(std::memory_order_acquire)
                    : nullptr;
                if (res.action == DnsAction::bypass) {
                    if (cb_obs) cb_obs->on_system_dns_bypassed();
                    send_direct(orig_pkt.data(), static_cast<UINT>(orig_pkt.size()), addr);
                    return;
                }
                if (system_dns && res.action == DnsAction::failed) {
                    system_dns_fallback_until_ms_.store(
                        steady_now_ms() + kSystemDnsFallbackCooldownMs,
                        std::memory_order_release);
                    if (cb_obs) cb_obs->on_system_dns_fallback();
                    send_direct(orig_pkt.data(), static_cast<UINT>(orig_pkt.size()), addr);
                    return;
                }
                if (system_dns) {
                    system_dns_fallback_until_ms_.store(0, std::memory_order_release);
                    if (cb_obs) {
                        if (res.action == DnsAction::cached) cb_obs->on_system_dns_cache_hit();
                        else cb_obs->on_system_dns_proxied();
                    }
                }
                if (!res.wire.empty()) {
                    inject_dns_reply6(orig_dst6, dest_port, app_src6, src_port,
                                      ifidx, subifidx, res.wire);
                }
            },
            /*skip_fast_path=*/true);
    }

    // IP version nibble of a raw packet (parked bytes are a whole datagram).
    static udp_family packet_family(const std::vector<uint8_t>& b) {
        return (!b.empty() && (b[0] >> 4) == 6) ? udp_family::v6 : udp_family::v4;
    }

    // A parked datagram whose port now has a decision (or was closed).
    void dispatch_decided(PolicyReader& policies, parked_packet& p) {
        handle_packet(policies, p.bytes.data(), static_cast<UINT>(p.bytes.size()), p.addr,
                      /*may_park=*/false);
    }

    void watchdog_loop(std::stop_token st) {
        PolicyReader policies(policies_);
        const auto tick = std::max(std::chrono::milliseconds{1}, park_deadline_ / 4);
        while (!st.stop_requested() && running_) {
            std::this_thread::sleep_for(tick);
            auto due = parker_.expire(std::chrono::steady_clock::now(), park_deadline_);
            for (auto& [port, packets] : due) {
                // No BIND seen in time (socket older than ProxyClaw, or the
                // strand is backed up): pin direct so the port stops parking.
                // If a decision landed meanwhile, the pin loses and the
                // packets follow that decision instead. Pinned per family of
                // what was parked; one record per port.
                bool pinned = false;
                for (const auto& p : packets)
                    pinned |= tracker_.pin_direct_if_empty(packet_family(p.bytes), port);
                if (pinned && decisions_) {
                    DecisionRecord rec;
                    rec.proto      = decision_proto::udp;
                    rec.local_port = port;
                    rec.verdict    = decision_verdict::direct;
                    rec.reason     = decision_reason::watchdog;
                    rec.at_ms      = decision_now_ms();
                    decisions_->record(rec);
                }
                released_watchdog_.fetch_add(packets.size(), std::memory_order_relaxed);
                for (auto& p : packets) dispatch_decided(policies, p);
            }
        }
    }

    void worker_loop(std::stop_token st) {
        uint8_t pkt_buf[65535];
        WINDIVERT_ADDRESS addr;
        // Per-worker view of the published policy table. The hot path below is
        // one atomic generation load; the table itself is only swapped when the
        // config actually changed.
        PolicyReader policies(policies_);

        uint32_t recv_errors = 0;
        // Exits on ERROR_NO_DATA: RECV shut down and queue drained.
        while (!st.stop_requested()) {
            UINT pkt_len = sizeof(pkt_buf);
            if (!WinDivertRecv(handle_, pkt_buf, pkt_len, &pkt_len, &addr)) {
                DWORD err = GetLastError();
                if (err == ERROR_NO_DATA || err == ERROR_INVALID_HANDLE) break;
                if ((recv_errors++ & 1023) == 0)
                    PC_LOG_WARN("[WD-NET-UDP] Recv error {} (x{})", err, recv_errors);
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }

            handle_packet(policies, pkt_buf, pkt_len, addr, /*may_park=*/true);
        }
    }

    // An IPv6 datagram. Port-53 DNS datagrams from any proxied or dns_only
    // port route through DnsResolver (honouring explicit rule dst_filter).
    // All other IPv6 datagrams follow ipv6.mode: proxy hands them to the
    // relay, block drops them, direct passes.
    void handle_ipv6(PolicyReader& policies, const uint8_t* pkt_buf, UINT pkt_len,
                     const WINDIVERT_ADDRESS& addr, const WINDIVERT_IPV6HDR& ip6,
                     uint16_t src_port, uint16_t dest_port,
                     const void* payload, UINT payload_len) {
        const auto tracked = tracker_.get_any_proxied(udp_family::v6, src_port);
        if (!tracked) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        uint8_t dst[16];
        std::memcpy(dst, ip6.DstAddr, sizeof(dst));   // network order

        if (dest_port == 53 && is_v6_dns_interceptable(dst)) {
            if (auto* resolver = dns_resolver_.load(std::memory_order_acquire)) {
                if (tracked->system_dns) {
                    if (system_dns_enabled_.load(std::memory_order_acquire)) {
                        handle_dns_v6(resolver, tracked->entry, pkt_buf, pkt_len, addr, ip6,
                                      src_port, dest_port, payload, payload_len, /*system_dns=*/true);
                        return;
                    }
                    send_direct(pkt_buf, pkt_len, addr);
                    return;
                }
                if (policies.evaluate_v6_rule_only(tracked->entry.policy_id, dst, dest_port)
                        == IpExcludeReason::none) {
                    handle_dns_v6(resolver, tracked->entry, pkt_buf, pkt_len, addr, ip6,
                                  src_port, dest_port, payload, payload_len);
                    return;
                }
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
        }

        if (tracked->dns_only || !ipv6_block_ || !ipv6_block_->load(std::memory_order_relaxed)) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        const auto& te = tracked->entry;
        if (policies.evaluate_v6(te.policy_id, is_local_scope_ipv6(dst), dst, dest_port)
                != IpExcludeReason::none) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        // Block mode, or proxy mode for a group whose proxy cannot reach
        // IPv6 (learned from its TCP CONNECTs / the probe): drop, so the
        // application falls back to IPv4.
        if (!ipv6_proxy_ || !ipv6_proxy_->load(std::memory_order_relaxed) ||
            (ipv6_egress_ && ipv6_egress_->unavailable(te.group_id))) {
            ipv6_blocked_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        UdpSession session{};
        session.orig_dst_v6   = true;
        std::memcpy(session.orig_dst_addr6.data(), dst, 16);
        session.orig_dst_port = htons(dest_port);
        session.app_src_port  = src_port;
        session.pid           = te.pid;
        session.group_id      = te.group_id;
        session.has_v6        = true;
        std::memcpy(session.app_src_addr6.data(), ip6.SrcAddr, 16);
        session.ifidx6        = addr.Network.IfIdx;
        session.subifidx6     = addr.Network.SubIfIdx;
        if (!session_table_.upsert(src_port, session)) {
            drop_count_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        UdpOutbound out;
        out.app_port      = src_port;
        out.group_id      = te.group_id;
        out.v6            = true;
        std::memcpy(out.dst_addr6.data(), dst, 16);
        out.dst_port_host = dest_port;
        if (payload && payload_len)
            out.payload.assign(static_cast<const uint8_t*>(payload),
                               static_cast<const uint8_t*>(payload) + payload_len);
        auto* sink = sink_.load(std::memory_order_acquire);
        if (sink && sink->submit(std::move(out))) {
            handoff_count_.fetch_add(1, std::memory_order_relaxed);
            ipv6_proxied_.fetch_add(1, std::memory_order_relaxed);
        } else {
            drop_count_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void handle_packet(PolicyReader& policies, uint8_t* pkt_buf, UINT pkt_len,
                       const WINDIVERT_ADDRESS& addr, bool may_park) {
        PWINDIVERT_IPHDR ip = nullptr;
        PWINDIVERT_IPV6HDR ip6 = nullptr;
        PWINDIVERT_UDPHDR udp = nullptr;
        PVOID payload = nullptr;
        UINT payload_len = 0;

        WinDivertHelperParsePacket(
            pkt_buf, pkt_len,
            &ip, &ip6, nullptr, nullptr, nullptr,
            nullptr, &udp, &payload, &payload_len, nullptr, nullptr);

        if ((!ip && !ip6) || !udp) {
            WinDivertSend(handle_, pkt_buf, pkt_len, nullptr, &addr);
            return;
        }

        uint16_t src_port = ntohs(udp->SrcPort);
        const udp_family family = ip6 ? udp_family::v6 : udp_family::v4;

        if (may_park && park_deadline_.count() > 0 &&
            tracker_.state(family, src_port) == udp_slot_state::empty) {
            parked_packet p{std::vector<uint8_t>(pkt_buf, pkt_buf + pkt_len), addr};
            const auto r = parker_.park(src_port, p, std::chrono::steady_clock::now(),
                                        [&] { return !tracker_.decided(family, src_port); });
            if (r == udp_park_result::parked) {
                park_count_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (r == udp_park_result::full) {
                park_full_.fetch_add(1, std::memory_order_relaxed);
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
            // decided meanwhile: fall through and follow the decision
        }

        if (ip6) {
            handle_ipv6(policies, pkt_buf, pkt_len, addr, *ip6, src_port, ntohs(udp->DstPort),
                        payload, payload_len);
            return;
        }

        // Check if this port is tracked for UDP proxy (or dns_only / system_dns)
        auto tracked = tracker_.get_any_proxied(udp_family::v4, src_port);
        if (!tracked) {
            // Not tracked — passthrough
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }
        const auto& te = tracked->entry;

        const uint32_t dest_ip = ntohl(ip->DstAddr);
        const uint16_t dest_port = ntohs(udp->DstPort);
        if (dest_port == 53 && is_v4_dns_interceptable(dest_ip)) {
            if (auto* resolver = dns_resolver_.load(std::memory_order_acquire)) {
                if (tracked->system_dns) {
                    if (system_dns_enabled_.load(std::memory_order_acquire)) {
                        handle_dns_v4(resolver, te, pkt_buf, pkt_len, addr, *ip, *udp,
                                      payload, payload_len, /*system_dns=*/true);
                        return;
                    }
                    send_direct(pkt_buf, pkt_len, addr);
                    return;
                }
                if (policies.evaluate_rule_only(te.policy_id, dest_ip, dest_port)
                        == IpExcludeReason::none) {
                    handle_dns_v4(resolver, te, pkt_buf, pkt_len, addr, *ip, *udp,
                                  payload, payload_len);
                    return;
                }
                send_direct(pkt_buf, pkt_len, addr);
                return;
            }
        }

        if (tracked->dns_only) {
            send_direct(pkt_buf, pkt_len, addr);
            return;
        }

        const auto exclude_reason = policies.evaluate(te.policy_id, dest_ip, dest_port);
        if (exclude_reason != IpExcludeReason::none) {
            send_direct(pkt_buf, pkt_len, addr);
            PC_LOG_DEBUG("[WD-NET-UDP] Direct PID={} port={} -> {}:{} reason={}",
                         te.pid, src_port,
                         CidrRange::uint_to_ip(dest_ip), dest_port,
                         ip_exclude_reason_name(exclude_reason));
            return;
        }

        // App-side metadata for reply injection; orig_dst_* is the most
        // recent destination, shown in the connection list.
        UdpSession session{};
        session.orig_dst_addr = ip->DstAddr;
        session.orig_dst_port = udp->DstPort;
        session.app_src_addr  = ip->SrcAddr;
        session.has_v4        = true;
        session.app_src_port  = src_port;
        session.pid           = te.pid;
        session.group_id      = te.group_id;
        session.ifidx         = addr.Network.IfIdx;
        session.subifidx      = addr.Network.SubIfIdx;
        if (!session_table_.upsert(src_port, session)) {
            drop_count_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        // Hand the datagram, with its own destination, to the relay. The
        // original packet is consumed (not re-injected).
        UdpOutbound out;
        out.app_port      = src_port;
        out.group_id      = te.group_id;
        out.dst_addr_net  = ip->DstAddr;
        out.dst_port_host = dest_port;
        if (payload && payload_len)
            out.payload.assign(static_cast<const uint8_t*>(payload),
                               static_cast<const uint8_t*>(payload) + payload_len);
        auto* sink = sink_.load(std::memory_order_acquire);
        if (sink && sink->submit(std::move(out))) {
            handoff_count_.fetch_add(1, std::memory_order_relaxed);
        } else {
            drop_count_.fetch_add(1, std::memory_order_relaxed);
        }
    }
};

} // namespace clew
