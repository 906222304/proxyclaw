#pragma once

// Strand-internal process tree + rule engine coordinator.
//
// Post-NtQuery refactor (2026-05-09):
//   - Initial tree population is driven by ETW EVENT_CONTROL_CODE_CAPTURE_STATE
//     (ProcessRundown(15)) on the same Microsoft-Windows-Kernel-Process session
//     used for real-time Start/Stop. NtQuerySystemInformation is gone — the
//     30s reconcile timer is gone too.
//   - Parent linkage uses (parent_pid, parent_psn). When the parent isn't yet
//     known we park the child, keyed by its own (pid, psn), in orphans_ and
//     attach it on the parent's first event arrival. Waiting orphans are
//     forgotten (they stay roots) 5s after the initial capture_state, by a
//     periodic sweep once they are older than kOrphanMaxAge, and by a sweep
//     after every lost-event rundown. See domain/orphan_registry.hpp.
//   - The same grace timer verifies the rundown actually covered the live
//     process set (EnumProcesses PID count vs tree). A capture_state issued
//     before the real-time consumer has attached can be dropped by the
//     kernel, leaving a tree of ~20 sync-resolved processes; the check
//     re-issues capture_state until coverage is reached (bounded), then
//     flips is_tree_ready().
//   - EventsLost from the ETW buffer callback debounces a re-issue of
//     capture_state via lost_debounce_timer_.
//
// All public methods assume the caller is already on the manager's strand;
// external code reaches them via strand_bound_manager.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef ASIO_STANDALONE
#define ASIO_STANDALONE
#endif

#include <winsock2.h>
#include <windows.h>

#include <asio.hpp>
#include <asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "config/types.hpp"                // AutoRule
#include "domain/orphan_registry.hpp"
#include "domain/tree_change_receiver.hpp" // push_urgency + tree_change_receiver
#include "process/etw_consumer.hpp"        // etw_consumer + etw_process_event
#include "process/flat_tree.hpp"
#include "process/process_info_cache.hpp"
#include "rules/rule_engine_v3.hpp"

namespace clew {

namespace domain {

struct prefetched_pid_chain {
    DWORD target_pid{0};
    uint64_t target_live_psn{INVALID_PSN};
    std::vector<live_process_info> chain; // [0] = target_pid, [1] = parent, ...
};

class process_tree_manager {
public:
    using strand_type = asio::strand<asio::io_context::executor_type>;

    process_tree_manager(asio::io_context& ioc, strand_type& strand);
    ~process_tree_manager() noexcept;

    process_tree_manager(const process_tree_manager&)            = delete;
    process_tree_manager& operator=(const process_tree_manager&) = delete;

    // Lifecycle (thread-safe: start may be called from any thread, internal
    // work is posted to the strand).
    void start();
    void stop() noexcept;

    // --- Mutation APIs (caller must be inside strand) ---
    bool hijack_pid(DWORD pid, bool tree_mode, uint32_t group_id);
    bool unhijack_pid(DWORD pid, bool tree_mode);

    bool batch_hijack(const std::vector<DWORD>& add,
                      const std::vector<DWORD>& remove,
                      bool tree_mode,
                      uint32_t group_id);

    // Per-process exclusion from one auto rule: runtime only, keyed by the
    // live (pid, psn), re-applies the rules. Not persisted.
    rule_engine_v3::exclude_result exclude_rule_pid(std::string_view rule_id, DWORD pid);
    bool unexclude_rule_pid(std::string_view rule_id, DWORD pid);

    // --- ETW entry point (single dispatch, called on strand after ETW thread posts) ---
    void apply_etw_event_on_strand(const etw_process_event& evt);

    // --- Off-strand OS query prefetch (safe from any thread, never touches tree_) ---
    [[nodiscard]] static prefetched_pid_chain prefetch_live_chain(DWORD pid, int max_depth = 3);

    // --- SOCKET-layer fallback (caller must be inside strand) ---
    // Resolve a PID the tree hasn't seen yet: query it and any unknown
    // ancestors from the OS, insert them top-down, and classify. The WinDivert
    // SOCKET layers call this when a CONNECT event names an unknown process —
    // such a process is by definition still alive, it is just younger than the
    // ~1-2s ETW ProcessStart latency. Returns true if `pid` is in the tree
    // afterwards; false means "not resolvable", i.e. pass the connection
    // through exactly as before this fallback existed.
    bool resolve_pid_now(DWORD pid, const prefetched_pid_chain* prefetched = nullptr);

    // --- Config sync ---
    void apply_auto_rules_from_config(const std::vector<AutoRule>& rules);

    // --- Listener registration ---
    void add_listener(tree_change_receiver* listener);

    // --- Query accessors (caller must be inside strand) ---
    [[nodiscard]] const flat_tree&       tree()  const noexcept { return tree_; }
    [[nodiscard]] flat_tree&             tree()        noexcept { return tree_; }
    [[nodiscard]] const rule_engine_v3&  rules() const noexcept { return rules_; }
    [[nodiscard]] rule_engine_v3&        rules()       noexcept { return rules_; }
    // Thread-safe shared (pid, psn) process metadata cache (safe off-strand).
    [[nodiscard]] const process_info_cache& info_cache() const noexcept { return info_cache_; }
    [[nodiscard]] process_info_cache&       info_cache()       noexcept { return info_cache_; }
    // is_initialized: true once start() has been called and rundown was
    // requested. The tree may still be filling from rundown events, but
    // HTTP API can serve from the partial state — UI startup time greatly
    // exceeds rundown processing time, so users observe a complete tree.
    [[nodiscard]] bool is_initialized() const noexcept { return started_; }
    // tree_ready: the initial rundown has been verified against the OS
    // process list (or the bounded retries ran out). Exposed via /api/stats
    // so harnesses can wait for a complete tree instead of sleeping.
    [[nodiscard]] bool is_tree_ready() const noexcept { return tree_ready_; }

private:
    void notify_tree_changed(std::string_view source, push_urgency urgency);

    // notify=false suppresses the per-entry UI push. The sync-resolve path uses
    // it because that push is a full projection refresh + serialize, and it
    // would otherwise run on the strand *before* the caller gets to write the
    // PortTracker entry -- delaying the write past the outgoing SYN.
    void handle_start_or_rundown(const etw_process_event& evt, bool is_rundown,
                                 bool notify = true);
    void handle_stop(const etw_process_event& evt);
    void handle_lost(const etw_process_event& evt);
    void schedule_rundown_grace(std::chrono::milliseconds delay);
    // Count live OS PIDs (EnumProcesses) and how many of them the tree lacks.
    void count_rundown_coverage(std::size_t& live, std::size_t& missing) const;

    // Attach a new entry to its parent given (parent_pid, parent_psn).
    // Falls back to orphans_ when the parent is unknown.
    void link_or_orphan(uint32_t new_idx, const etw_process_event& evt);

    // Drain orphans waiting for `psn` and attach them to `parent_idx`.
    void drain_orphans_for(uint64_t psn, uint32_t parent_idx);

    // Forget orphans older than kOrphanMaxAge, then re-arm every
    // kOrphanSweepPeriod. Also armed early after a lost-event rundown.
    void schedule_orphan_sweep(std::chrono::milliseconds delay);
    static constexpr std::chrono::seconds kOrphanMaxAge{10};
    static constexpr std::chrono::seconds kOrphanSweepPeriod{30};

    asio::io_context&   ioc_;
    strand_type&        strand_;
    asio::steady_timer  rundown_grace_timer_;
    asio::steady_timer  lost_debounce_timer_;
    asio::steady_timer  orphan_sweep_timer_;

    process_info_cache info_cache_;
    flat_tree          tree_;
    rule_engine_v3     rules_;

    std::unique_ptr<etw_consumer> etw_;

    std::vector<tree_change_receiver*> listeners_;

    // Children waiting for their parent, keyed by (pid, psn), never by tree
    // index (compact() renumbers). Bounded; see orphan_registry.
    orphan_registry orphans_;

    bool started_{false};
    bool lost_pending_{false};   // simple debounce guard
    bool tree_ready_{false};
    int  rundown_attempts_{0};
};

} // namespace domain
} // namespace clew
