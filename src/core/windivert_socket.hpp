#pragma once

// WinDivert SOCKET layer: SNIFF + RECV_ONLY mode.
// Observes outbound TCP connect() / close() events and publishes exactly one
// decision per CONNECT into the PortTracker for the NETWORK layer.
//
// Integrates with Asio IOCP via overlapped_ptr (verified in Phase 3 PoC).
// Handler runs on strand — direct access to flat_tree side_map, no locks.
//
// WinDivert constraint: SOCKET layer requires WINDIVERT_FLAG_RECV_ONLY.
// No WinDivertSend needed — SNIFF mode auto-passes events.
//
// Decision publishing (docs/ARCHITECTURE.md, "SYN parking"):
//   - Every CONNECT produces one published decision, `proxied` or `direct`.
//     Failure paths (unknown PID that cannot be resolved, excluded
//     destination) publish `direct` — a decision, not an absence — so the
//     only way a port stays `pending` is that the event never arrived.
//   - clew's own connections are decided `direct` before any rule is
//     consulted. The SOCKET filter no longer excludes our PID: with parking,
//     an unobserved self connection would park for the full watchdog and
//     pollute the watchdog counter. A hardcoded guard replaces the filter
//     clause; a user rule like `*.exe` must never loop upstream connections.
//   - Our own re-injected SYN re-traverses ALE and yields a second CONNECT
//     (PID 4) for the same flow. It is recognised by the tracker (same remote,
//     decision younger than the TTL) and ignored.
//   - CLOSE fires at closesocket(), before the wire is done. It clears
//     `direct` / `abandoned` / `pending` slots; `proxied` slots belong to the
//     relay and are cleared at relay teardown.
//   - IPv6 (a non-IPv4-mapped remote on the IPv6 layer) never touches the
//     IPv4 PortTracker: decide_v6() gives a per-port verdict (proxy / block /
//     allow) to the IPv6 NETWORK handle (windivert_network_v6.hpp) through
//     the ipv6 listener, which publishes the flow for `proxy`. Evaluating it
//     as IPv4 would read the low 32 bits of the v6 address as a destination.
//   - Every CONNECT that reaches a verdict (including IPv6 and a decision
//     rejected as late) also writes one DecisionRecord to the DecisionLog,
//     after the publish so it never delays the parked SYN. The connection
//     list reads that record instead of re-evaluating the current rules.
//   - With SYN parking switched off (no syn_parker), only `proxied`
//     decisions are published, unknown PIDs are not resolved, and the
//     tracker stays effectively two-state — exactly the pre-parking behavior.
//     Resolving without parking is worse than either: the decision lands
//     mid-flow and breaks the connection (see decide()).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <windivert.h>

#define ASIO_STANDALONE
#include <asio.hpp>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <format>
#include <atomic>
#include <functional>
#include <thread>
#include <unordered_map>
#include <vector>
#include "proxy/ipv6_egress.hpp"
#include "core/log.hpp"

#include "process/flat_tree.hpp"
#include "core/decision_log.hpp"
#include "core/ip_family.hpp"
#include "core/ipv6_flow_table.hpp"
#include "core/ipv6_gate.hpp"
#include "core/latency_histogram.hpp"
#include "core/port_tracker.hpp"
#include "core/syn_parker.hpp"
#include "rules/rule_engine_v3.hpp"

namespace clew {

class windivert_socket {
public:
    // resolve_unknown_pid: called on the strand when a CONNECT event names a
    // PID the tree doesn't know yet (see process_tree_manager::resolve_pid_now).
    // Returns true once the PID is in the tree.
    // parker: the SYN-parking pool/injector, or nullptr when parking is off.
    // decisions: per-connection decision record, or nullptr (not recorded).
    windivert_socket(asio::io_context& ioc,
                     asio::strand<asio::io_context::executor_type>& strand,
                     flat_tree& tree,
                     rule_engine_v3& rules,
                     PortTracker& tracker,
                     std::function<bool(DWORD)> resolve_unknown_pid,
                     syn_parker* parker = nullptr,
                     DecisionLog* decisions = nullptr)
        : ioc_(ioc)
        , strand_(strand)
        , tree_(tree)
        , rules_(rules)
        , tracker_(tracker)
        , resolve_unknown_pid_(std::move(resolve_unknown_pid))
        , parker_(parker)
        , decisions_(decisions)
        , self_pid_(GetCurrentProcessId())
    {}

    ~windivert_socket() { close(); }

    // IPv6 (ipv6_gate.hpp, ipv6_flow_table.hpp). `block` and `proxy` are
    // read on every IPv6 CONNECT (ipv6.mode, changeable at runtime: proxy
    // implies block); the listener gets the verdict per local port, with the
    // flow to publish for `proxy`, and v6_verdict::none on CLOSE. Set before
    // start().
    using ipv6_listener = std::function<void(uint16_t, v6_verdict, const v6_flow*)>;
    void set_ipv6(const std::atomic<bool>* block, const std::atomic<bool>* proxy,
                  ipv6_listener listener) {
        ipv6_block_    = block;
        ipv6_proxy_    = proxy;
        ipv6_listener_ = std::move(listener);
    }

    // ipv6.mode = proxy: groups whose proxy cannot reach IPv6 are blocked
    // instead (so applications fall back to IPv4). Optional.
    void set_ipv6_egress(ipv6_egress* egress) { ipv6_egress_ = egress; }

    // True when the [::1] IPv6 acceptor is bound so IPv6 TCP:53 can always be
    // redirected to DnsResolver even when ipv6.mode is "block" or "direct".
    void set_ipv6_dns_redirect(bool ready) { ipv6_dns_redirect_ = ready; }

    bool open() {
        // No `processId != self` clause: see the header comment.
        const char* filter =
            "outbound and !loopback and tcp "
            "and (event == CONNECT or event == CLOSE)";

        handle_ = WinDivertOpen(filter, WINDIVERT_LAYER_SOCKET, 0,
                                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);

        if (handle_ == INVALID_HANDLE_VALUE) {
            PC_LOG_ERROR("[WD-SOCKET] Open failed: {}", GetLastError());
            return false;
        }

        // Not associated with the io_context's IOCP: WinDivertShutdown (and
        // every other synchronous WinDivert call) issues its ioctl with an
        // OVERLAPPED on the caller's stack whose hEvent lacks the low bit, so
        // on an IOCP-associated handle its completion is also queued to the
        // port. An io_context worker then dequeued a pointer into the main
        // thread's (already unwound) shutdown stack and ran it as an Asio
        // operation: the exit crashes (0xC0000005 / 0xC0000409) and hangs
        // seen in the shutdown stress test. A dedicated receive thread
        // avoids the association altogether.
        use_iocp_ = false;

        PC_LOG_INFO("[WD-SOCKET] Opened (SNIFF+RECV_ONLY, IOCP={}, parking={})",
                    use_iocp_, parker_ != nullptr);
        return true;
    }

    void start() {
        if (handle_ == INVALID_HANDLE_VALUE) return;
        running_ = true;

        if (use_iocp_) {
            async_recv();
        } else {
            // Fallback: blocking thread posts to strand
            blocking_thread_ = std::jthread([this]() { blocking_recv_loop(); });
        }
    }

    // Shutdown phase 1: WinDivertShutdown(BOTH) makes the pending/blocked
    // receive fail (the IOCP completion sees running_=false and does not
    // re-arm), then the fallback thread is joined. The handle itself is closed
    // by close() once the io_context workers are joined, so no strand handler
    // can be inside WinDivertRecvEx on a closed (possibly reused) handle.
    void stop() {
        if (stopped_) return;
        stopped_ = true;
        running_ = false;
        if (handle_ != INVALID_HANDLE_VALUE && !WinDivertShutdown(handle_, WINDIVERT_SHUTDOWN_BOTH))
            PC_LOG_WARN("[WD-SOCKET] WinDivertShutdown failed: {}", GetLastError());
        if (blocking_thread_.joinable()) blocking_thread_.join();
    }

    // Shutdown phase 2 (after the io_context workers are joined).
    void close() {
        stop();
        if (handle_ == INVALID_HANDLE_VALUE) return;
        WinDivertClose(handle_);
        handle_ = INVALID_HANDLE_VALUE;
        PC_LOG_INFO("[WD-SOCKET] Closed (connect={} close={} proxied={} self={} echo={} late={})",
                    connect_count_.load(), close_count_.load(), match_count_.load(),
                    self_direct_count_.load(), echo_count_.load(),
                    late_rejected_count_.load());
    }

    // Counters (relaxed atomics; written on the strand, read by /api/stats).
    struct counters {
        uint64_t connect_events;
        uint64_t close_events;
        uint64_t proxied_decisions;
        uint64_t direct_decisions;
        uint64_t self_direct;          // item 10 guard fired
        uint64_t echo_ignored;         // item 24: phantom CONNECT of our own injection
        uint64_t late_rejected;        // item 7: decision arrived after the watchdog released
        uint64_t late_rejected_proxied;// ...of which would have been proxied (= proxy missed)
        uint64_t close_while_pending;  // CLOSE emptied a pending slot (parked SYN dropped)
        uint64_t ipv6_unmanaged;       // IPv6 CONNECTs (all of them; name kept for the API)
        uint64_t ipv6_blocked;         // ...of which refused so a proxied process falls back to IPv4
        uint64_t ipv6_proxied;         // ...of which handed to the IPv6 acceptor (ipv6.mode = proxy)
        latency_snapshot decision_latency; // kernel CONNECT -> decision publish (us)
        latency_snapshot dispatch_latency; // WinDivertRecv -> decision publish (us)
    };
    counters snapshot() const {
        return {connect_count_.load(), close_count_.load(), match_count_.load(),
                direct_count_.load(), self_direct_count_.load(), echo_count_.load(),
                late_rejected_count_.load(), late_rejected_proxied_count_.load(),
                close_while_pending_count_.load(), ipv6_unmanaged_count_.load(),
                ipv6_blocked_count_.load(), ipv6_proxied_count_.load(),
                decision_latency_.snapshot(), dispatch_latency_.snapshot()};
    }

private:
    asio::io_context& ioc_;
    asio::strand<asio::io_context::executor_type>& strand_;
    flat_tree& tree_;
    rule_engine_v3& rules_;
    PortTracker& tracker_;
    std::function<bool(DWORD)> resolve_unknown_pid_;
    syn_parker* parker_;
    DecisionLog* decisions_;
    const DWORD self_pid_;

    HANDLE handle_{INVALID_HANDLE_VALUE};
    bool use_iocp_{true};
    bool stopped_{false};
    std::atomic<bool> running_{false};
    std::jthread blocking_thread_;

    WINDIVERT_ADDRESS addr_{};
    UINT addr_len_{sizeof(WINDIVERT_ADDRESS)};

    std::atomic<uint64_t> connect_count_{0};
    std::atomic<uint64_t> close_count_{0};
    std::atomic<uint64_t> match_count_{0};
    std::atomic<uint64_t> direct_count_{0};
    std::atomic<uint64_t> self_direct_count_{0};
    std::atomic<uint64_t> echo_count_{0};
    std::atomic<uint64_t> late_rejected_count_{0};
    std::atomic<uint64_t> late_rejected_proxied_count_{0};
    std::atomic<uint64_t> close_while_pending_count_{0};
    std::atomic<uint64_t> ipv6_unmanaged_count_{0};
    std::atomic<uint64_t> ipv6_blocked_count_{0};
    const std::atomic<bool>* ipv6_block_{nullptr};
    const std::atomic<bool>* ipv6_proxy_{nullptr};
    ipv6_egress* ipv6_egress_{nullptr};
    bool ipv6_dns_redirect_{false};
    ipv6_listener ipv6_listener_;
    std::atomic<uint64_t> ipv6_proxied_count_{0};
    latency_histogram decision_latency_;
    latency_histogram dispatch_latency_;

    static void bump(std::atomic<uint64_t>& c) { c.fetch_add(1, std::memory_order_relaxed); }

    void record_connect_latency(int64_t kernel_ts, int64_t recv_qpc) noexcept {
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        const int64_t freq = tracker_.qpc_frequency();
        decision_latency_.record(ticks_to_us(now.QuadPart - kernel_ts, freq));
        if (recv_qpc > 0) {
            dispatch_latency_.record(ticks_to_us(now.QuadPart - recv_qpc, freq));
        }
    }

    // ---- Asio IOCP async path ----

    void async_recv() {
        if (!running_) return;

        asio::windows::overlapped_ptr op{
            strand_,
            [this](std::error_code ec, std::size_t) {
                if (!ec && running_) {
                    on_socket_event(addr_, 0);
                    async_recv();
                }
            }
        };

        BOOL ok = WinDivertRecvEx(
            handle_, nullptr, 0, nullptr, 0,
            &addr_, &addr_len_, op.get());

        DWORD err = GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            op.release();
        } else if (ok) {
            op.complete(std::error_code{}, 0);
        } else {
            if (running_)
                PC_LOG_ERROR("[WD-SOCKET] RecvEx error: {}", err);
        }
    }

    // ---- Blocking fallback path ----

    void blocking_recv_loop() {
        WINDIVERT_ADDRESS addr;
        while (running_) {
            UINT recv_len = 0;
            if (!WinDivertRecv(handle_, nullptr, 0, &recv_len, &addr)) {
                DWORD err = GetLastError();
                if (err == ERROR_NO_DATA || err == ERROR_INVALID_HANDLE) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(1));  // no hot spin
                continue;
            }
            LARGE_INTEGER recv_qpc{};
            QueryPerformanceCounter(&recv_qpc);
            asio::post(strand_, [this, addr, recv_qpc = recv_qpc.QuadPart]() {
                on_socket_event(addr, recv_qpc);
            });
        }
    }

    // ---- Event handlers (run on strand) ----

    void on_socket_event(const WINDIVERT_ADDRESS& addr, int64_t recv_qpc) {
        // SNIFF mode: no WinDivertSend needed, event auto-passes
        // IPv6 is out of the decision path (header comment). Its CLOSE must
        // not touch the IPv4 slot that shares the port number either.
        if (is_unmanaged_ipv6(addr.IPv6 != 0, addr.Socket.RemoteAddr)) {
            const auto port = static_cast<uint16_t>(addr.Socket.LocalPort);
            if (addr.Event == WINDIVERT_EVENT_SOCKET_CONNECT) {
                bump(ipv6_unmanaged_count_);
                DecisionRecord rec;
                rec.pid   = addr.Socket.ProcessId;
                rec.flags = decision_flags::IPV6;
                v6_flow flow;
                const v6_verdict v = decide_v6(rec.pid, addr, rec, flow);
                if (ipv6_listener_) ipv6_listener_(port, v, v == v6_verdict::proxy ? &flow : nullptr);
                record_connect_latency(addr.Timestamp, recv_qpc);
                if (v == v6_verdict::proxy) {
                    bump(ipv6_proxied_count_);
                    PC_LOG_DEBUG("[WD-SOCKET] IPv6 Match PID={} port={} remote port={} group={}",
                                 rec.pid, port, flow.remote_port, flow.group_id);
                } else if (v == v6_verdict::block) {
                    bump(ipv6_blocked_count_);
                    PC_LOG_DEBUG("[WD-SOCKET] IPv6 blocked PID={} port={} remote port={} "
                                 "(falls back to IPv4)", rec.pid, port,
                                 static_cast<uint16_t>(addr.Socket.RemotePort));
                }
                record_decision(rec, addr);
            } else if (addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE) {
                if (ipv6_listener_) ipv6_listener_(port, v6_verdict::none, nullptr);
            }
            return;
        }
        if (addr.Event == WINDIVERT_EVENT_SOCKET_CLOSE) { on_close(addr); return; }
        if (addr.Event != WINDIVERT_EVENT_SOCKET_CONNECT) return;
        on_connect(addr, recv_qpc);
    }

    void on_connect(const WINDIVERT_ADDRESS& addr, int64_t recv_qpc) {
        bump(connect_count_);

        const DWORD    pid         = addr.Socket.ProcessId;
        const uint16_t src_port    = static_cast<uint16_t>(addr.Socket.LocalPort);
        const uint16_t remote_port = static_cast<uint16_t>(addr.Socket.RemotePort);

        // Item 24: the CONNECT our own re-injected SYN produced. Checked first
        // so it costs neither a tree lookup nor a resolve.
        if (tracker_.is_echo(src_port, addr.Timestamp, addr.Socket.RemoteAddr, remote_port)) {
            bump(echo_count_);
            return;
        }

        TrackerEntry te{};
        std::memcpy(te.remote_addr, addr.Socket.RemoteAddr, sizeof(te.remote_addr));
        te.remote_port = remote_port;
        te.group_id    = NO_PROXY;

        DecisionRecord rec;
        rec.pid = pid;
        const slot_state decision = decide(pid, addr, te, rec);

        if (decision == slot_state::direct) {
            bump(direct_count_);
            PC_LOG_DEBUG("[WD-SOCKET] Direct PID={} port={} -> {}:{} reason={}",
                         pid, src_port, CidrRange::uint_to_ip(te.remote_addr[0]),
                         remote_port, decision_reason_name(rec.reason));
            // Parking off: keep the pre-parking two-state table (item 14).
            if (!parker_) {
                record_connect_latency(addr.Timestamp, recv_qpc);
                record_decision(rec, addr);
                return;
            }
        }

        const auto r = tracker_.publish(src_port, decision, te, addr.Timestamp);
        switch (r.outcome) {
        case publish_outcome::late_rejected:
            record_connect_latency(addr.Timestamp, recv_qpc);
            bump(late_rejected_count_);
            // The flow already left direct: that is what the record says.
            // The rejected decision survives as source / rule / LATE_PROXIED.
            rec.verdict  = decision_verdict::direct;
            rec.reason   = decision_reason::late;
            rec.group_id = DECISION_NO_GROUP;
            if (decision == slot_state::proxied) rec.flags |= decision_flags::LATE_PROXIED;
            record_decision(rec, addr);
            if (decision == slot_state::proxied) {
                bump(late_rejected_proxied_count_);
                PC_LOG_INFO("[WD-SOCKET] Late decision rejected: PID={} port={} -> {}:{} "
                            "would have been proxied (group={}); flow already released direct",
                            pid, src_port, CidrRange::uint_to_ip(te.remote_addr[0]),
                            remote_port, te.group_id);
            }
            return;
        case publish_outcome::released_parked:
            if (parker_) parker_->release(r.parked, src_port, decision);
            break;
        case publish_outcome::stored:
            break;
        }
        // After the publish (and the parked SYN's hand-off): off the
        // SYN's critical path.
        record_connect_latency(addr.Timestamp, recv_qpc);
        record_decision(rec, addr);

        if (decision == slot_state::proxied) {
            bump(match_count_);
            PC_LOG_DEBUG("[WD-SOCKET] Match PID={} port={} -> {}:{} group={}{}",
                         pid, src_port, CidrRange::uint_to_ip(te.remote_addr[0]),
                         remote_port, te.group_id,
                         r.outcome == publish_outcome::released_parked ? " (parked)" : "");
        }
    }

    // Stamp the record with the event's key and append it. O(1), no
    // allocation (DecisionLog::record).
    void record_decision(DecisionRecord& rec, const WINDIVERT_ADDRESS& addr) {
        if (!decisions_) return;
        rec.proto       = decision_proto::tcp;
        rec.local_port  = static_cast<uint16_t>(addr.Socket.LocalPort);
        rec.remote_port = static_cast<uint16_t>(addr.Socket.RemotePort);
        if (rec.flags & decision_flags::IPV6) {
            std::memcpy(rec.remote_addr, addr.Socket.RemoteAddr, sizeof(rec.remote_addr));
        } else {
            rec.remote_addr[0] = addr.Socket.RemoteAddr[0];   // IPv4(-mapped): word [0] only
        }
        rec.config_version = rules_.config_version();
        rec.at_ms          = decision_now_ms();
        decisions_->record(rec);
    }

    // The decision for one CONNECT. Fills te.group_id when proxied, and
    // rec's verdict / reason / source / rule / group / psn.
    slot_state decide(DWORD pid, const WINDIVERT_ADDRESS& addr, TrackerEntry& te, DecisionRecord& rec) {
        // Item 10: never proxy ourselves, whatever the rules say. Our upstream
        // connections (relay -> SOCKS5 server, group test, DNS forwarder) are
        // the flows a broad rule would otherwise loop back into the acceptor.
        if (pid == self_pid_) {
            bump(self_direct_count_);
            rec.reason = decision_reason::self;
            return slot_state::direct;
        }

        // Make sure the tree holds *this* process (strand-safe, no locks).
        // Unknown PID: nearly always a process younger than the ~1-2s ETW
        // ProcessStart latency; it is connecting right now, so it is alive and
        // can be resolved on the spot. Known PID: verified against the live
        // PSN, because ETW STOP is just as late and a recycled PID would
        // otherwise inherit its dead predecessor's classification.
        //
        // Only with parking. Without it the SYN is already on the wire, and a
        // decision published ~100us later lands mid-flow: the NETWORK layer
        // starts reflecting an established direct connection and the TLS
        // handshake times out (measured 20/20 with resolve on, parking off).
        // The kill switch therefore means the pre-parking path: known PIDs
        // only, no resolve, no identity check.
        if (parker_ && resolve_unknown_pid_ && !resolve_unknown_pid_(pid)) {
            rec.reason = decision_reason::unknown_pid;
            return slot_state::direct;
        }
        // The resolve may append to the tree, which can reallocate entries_,
        // so look up after it rather than reusing an earlier index.
        const uint32_t idx = tree_.find_by_pid(pid);
        if (idx == INVALID_IDX) {
            rec.reason = decision_reason::unknown_pid;
            return slot_state::direct;
        }

        const auto& entry = tree_.at(idx);
        rec.psn = entry.psn;
        if (!entry.alive || !entry.is_proxied()) {
            if (const auto excl = rules_.child_excluded_origin(entry); excl.policy_id != 0) {
                rec.source    = excl.source;
                rec.policy_id = excl.policy_id;
                rec.reason    = decision_reason::rule_exclude_child;
            } else {
                rec.reason = decision_reason::not_proxied;
            }
            return slot_state::direct;
        }
        const auto origin = rules_.origin_of(entry);
        rec.source    = origin.source;
        rec.policy_id = origin.policy_id;

        const uint32_t dest_ip = addr.Socket.RemoteAddr[0];
        const auto dest_port = static_cast<uint16_t>(addr.Socket.RemotePort);
        const bool is_dns = (dest_port == 53 && is_v4_dns_interceptable(dest_ip));
        const auto exclude_reason = is_dns
            ? rules_.dns_route_reason(tree_, pid, dest_ip, dest_port)
            : rules_.route_reason(tree_, pid, /*is_udp=*/false, dest_ip, dest_port);
        if (exclude_reason != IpExcludeReason::none) {
            rec.reason = to_decision_reason(exclude_reason);
            return slot_state::direct;
        }

        te.group_id  = entry.group_id;
        rec.verdict  = decision_verdict::proxied;
        rec.reason   = decision_reason::none;
        rec.group_id = entry.group_id;
        return slot_state::proxied;
    }

    // The verdict for an IPv6 CONNECT. Block only what would have been
    // proxied had it been IPv4: a proxied process, its rule covering TCP and
    // this destination port, the remote not local-scope. Port-53 TCP DNS is
    // always proxied to the IPv6 acceptor (which serves it via DnsResolver)
    // when available, even for LAN IPv6 DNS or ipv6.mode == block.
    v6_verdict decide_v6(DWORD pid, const WINDIVERT_ADDRESS& addr, DecisionRecord& rec,
                         v6_flow& flow) {
        rec.reason = decision_reason::not_proxied;
        if (pid == self_pid_) { rec.reason = decision_reason::self; return v6_verdict::allow; }
        if (resolve_unknown_pid_ && !resolve_unknown_pid_(pid)) {
            rec.reason = decision_reason::unknown_pid;
            return v6_verdict::allow;
        }
        const uint32_t idx = tree_.find_by_pid(pid);
        if (idx == INVALID_IDX) { rec.reason = decision_reason::unknown_pid; return v6_verdict::allow; }
        const auto& entry = tree_.at(idx);
        rec.psn = entry.psn;
        if (!entry.alive || !entry.is_proxied()) {
            if (const auto excl = rules_.child_excluded_origin(entry); excl.policy_id != 0) {
                rec.source    = excl.source;
                rec.policy_id = excl.policy_id;
                rec.reason    = decision_reason::rule_exclude_child;
            }
            return v6_verdict::allow;
        }
        const auto origin = rules_.origin_of(entry);
        rec.source    = origin.source;
        rec.policy_id = origin.policy_id;

        const auto remote = ipv6_bytes_from_socket(addr.Socket.RemoteAddr);
        const auto remote_port = static_cast<uint16_t>(addr.Socket.RemotePort);
        if (remote_port == 53 && is_v6_dns_interceptable(remote.data())) {
            const auto why = rules_.dns_route_reason_v6(tree_, pid, remote.data(), remote_port);
            if (why != IpExcludeReason::none) {
                rec.reason = to_decision_reason(why);
                return v6_verdict::allow;
            }
            if (ipv6_dns_redirect_) {
                flow.remote      = remote;
                flow.remote_port = remote_port;
                flow.group_id    = entry.group_id;
                rec.verdict  = decision_verdict::proxied;
                rec.reason   = decision_reason::none;
                rec.group_id = entry.group_id;
                return v6_verdict::proxy;
            }
            if (!ipv6_block_ || !ipv6_block_->load(std::memory_order_relaxed)) {
                rec.reason = decision_reason::ipv6;
                return v6_verdict::allow;
            }
            rec.reason = decision_reason::ipv6_blocked;
            return v6_verdict::block;
        }

        const auto why = rules_.route_reason_v6(tree_, pid, /*is_udp=*/false,
                                                is_local_scope_ipv6(remote.data()),
                                                remote.data(), remote_port);
        if (why != IpExcludeReason::none) {
            rec.reason = to_decision_reason(why);
            return v6_verdict::allow;
        }
        if (!ipv6_block_ || !ipv6_block_->load(std::memory_order_relaxed)) {
            rec.reason = decision_reason::ipv6;
            return v6_verdict::allow;
        }
        if (ipv6_proxy_ && ipv6_proxy_->load(std::memory_order_relaxed)) {
            if (ipv6_egress_ && ipv6_egress_->unavailable(entry.group_id)) {
                rec.reason = decision_reason::ipv6_no_egress;
                return v6_verdict::block;
            }
            flow.remote      = remote;
            flow.remote_port = remote_port;
            flow.group_id    = entry.group_id;
            rec.verdict  = decision_verdict::proxied;
            rec.reason   = decision_reason::none;
            rec.group_id = entry.group_id;
            return v6_verdict::proxy;
        }
        rec.reason = decision_reason::ipv6_blocked;
        return v6_verdict::block;
    }

    void on_close(const WINDIVERT_ADDRESS& addr) {
        bump(close_count_);
        const uint16_t src_port = static_cast<uint16_t>(addr.Socket.LocalPort);
        if (auto idx = tracker_.on_close(src_port, addr.Timestamp)) {
            // The flow closed before its SYN was ever released: the socket is
            // gone, the packet is dropped, the pool slot goes back.
            bump(close_while_pending_count_);
            if (parker_) parker_->free_slot(*idx);
        }
    }
};

} // namespace clew
