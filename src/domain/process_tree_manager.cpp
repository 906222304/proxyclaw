#include "domain/process_tree_manager.hpp"

#include <algorithm>
#include <chrono>
#include <system_error>
#include <utility>
#include <vector>

#include <psapi.h>

#include "core/log.hpp"
#include "domain/tree_change_receiver.hpp"

namespace clew::domain {

process_tree_manager::process_tree_manager(asio::io_context& ioc, strand_type& strand)
    : ioc_(ioc)
    , strand_(strand)
    , rundown_grace_timer_(ioc)
    , lost_debounce_timer_(ioc)
    , orphan_sweep_timer_(ioc) {
    rules_.set_info_cache(&info_cache_);
}

process_tree_manager::~process_tree_manager() noexcept {
    try {
        stop();
    } catch (const std::exception& e) {
        PC_LOG_ERROR("[TreeMgr] destructor caught: {}", e.what());
    } catch (...) {
        PC_LOG_ERROR("[TreeMgr] destructor caught non-std exception");
    }
}

void process_tree_manager::start() {
    if (started_) return;
    started_ = true;

    PC_LOG_INFO("[TreeMgr] Starting (ETW+capture_state, no NtQuery)...");

    // ETW consumer posts every event onto the strand. The DTO carries
    // {kind, pid, psn, parent_pid, parent_psn, create_time, exit_time,
    //  image_name, lost_count} — no separate START/STOP entry points.
    etw_ = std::make_unique<etw_consumer>([this](const etw_process_event& evt) {
        asio::post(strand_, [this, evt]() mutable {
            apply_etw_event_on_strand(evt);
        });
    });
    if (!etw_->start()) {
        PC_LOG_ERROR("[TreeMgr] ETW consumer failed to start");
        return;
    }

    // Initial population. capture_state runs synchronously on the
    // ETW kernel side, then ProcessRundown(15) events stream in via the
    // same callback path as real-time Start/Stop.
    asio::post(strand_, [this]() {
        etw_->request_rundown();
        rundown_attempts_ = 1;
        schedule_rundown_grace(std::chrono::seconds(5));
        schedule_orphan_sweep(kOrphanSweepPeriod);
    });
}

void process_tree_manager::stop() noexcept {
    if (!started_) return;
    started_ = false;

    std::error_code ec;
    rundown_grace_timer_.cancel(ec);
    lost_debounce_timer_.cancel(ec);
    orphan_sweep_timer_.cancel(ec);
    if (etw_) etw_->stop();

    PC_LOG_INFO("[TreeMgr] Stopped");
}

void process_tree_manager::add_listener(tree_change_receiver* listener) {
    if (listener) listeners_.push_back(listener);
}

void process_tree_manager::notify_tree_changed(std::string_view source, push_urgency urgency) {
    PC_LOG_DEBUG("[tree-change] source={}", source);
    for (auto* l : listeners_) l->on_tree_changed(urgency);
}

// --- Mutation APIs ---

bool process_tree_manager::hijack_pid(DWORD pid, bool tree_mode, uint32_t gid) {
    // A process younger than the ETW ProcessStart latency (1-3s, more on a
    // loaded box) is alive but not in the tree yet. Resolve it from the OS
    // instead of answering 404 for a PID the caller can see running; the
    // late ETW START is then an idempotent no-op.
    if (tree_.find_by_pid(pid) == INVALID_IDX && !resolve_pid_now(pid)) return false;
    if (tree_mode) {
        rules_.manual_hijack_tree(tree_, pid, gid);
    } else {
        rules_.manual_hijack(tree_, pid, gid);
    }
    notify_tree_changed("manual_hijack", push_urgency::immediate);
    return true;
}

bool process_tree_manager::unhijack_pid(DWORD pid, bool tree_mode) {
    if (tree_.find_by_pid(pid) == INVALID_IDX) return false;
    if (tree_mode) {
        rules_.manual_unhijack_tree(tree_, pid);
    } else {
        rules_.manual_unhijack(tree_, pid);
    }
    notify_tree_changed("manual_unhijack", push_urgency::immediate);
    return true;
}

bool process_tree_manager::batch_hijack(const std::vector<DWORD>& add,
                                        const std::vector<DWORD>& remove,
                                        bool tree_mode,
                                        uint32_t gid) {
    std::size_t changes = 0;

    for (auto pid : add) {
        // Same young-process fallback as hijack_pid.
        if (tree_.find_by_pid(pid) != INVALID_IDX || resolve_pid_now(pid)) {
            if (tree_mode) rules_.manual_hijack_tree(tree_, pid, gid);
            else           rules_.manual_hijack(tree_, pid, gid);
            ++changes;
        }
    }
    for (auto pid : remove) {
        if (tree_.find_by_pid(pid) != INVALID_IDX) {
            if (tree_mode) rules_.manual_unhijack_tree(tree_, pid);
            else           rules_.manual_unhijack(tree_, pid);
            ++changes;
        }
    }

    if (changes > 0) notify_tree_changed("batch_hijack", push_urgency::immediate);
    return changes > 0;
}

rule_engine_v3::exclude_result process_tree_manager::exclude_rule_pid(std::string_view rule_id,
                                                                      DWORD pid) {
    // Runtime-only state on the engine: no config mutation, nothing saved.
    // Re-apply so the entry (and what it would have passed on to its
    // children) loses the rule, exactly as a full rule reload would.
    const auto r = rules_.exclude_pid(tree_, rule_id, pid);
    if (r == rule_engine_v3::exclude_result::ok) {
        rules_.apply_auto_rules(tree_);
        notify_tree_changed("rule_exclude", push_urgency::immediate);
    }
    return r;
}

bool process_tree_manager::unexclude_rule_pid(std::string_view rule_id, DWORD pid) {
    bool ok = rules_.unexclude_pid(rule_id, pid);
    if (ok) {
        rules_.apply_auto_rules(tree_);
        notify_tree_changed("rule_unexclude", push_urgency::immediate);
    }
    return ok;
}

void process_tree_manager::apply_auto_rules_from_config(const std::vector<AutoRule>& rules) {
    rules_.set_auto_rules(rules);
    rules_.apply_auto_rules(tree_);
    notify_tree_changed("auto_rules_apply", push_urgency::immediate);
}

// --- ETW dispatch ---

void process_tree_manager::apply_etw_event_on_strand(const etw_process_event& evt) {
    switch (evt.kind) {
        case etw_process_event_kind::START:
            handle_start_or_rundown(evt, /*is_rundown=*/false);
            break;
        case etw_process_event_kind::RUNDOWN:
            handle_start_or_rundown(evt, /*is_rundown=*/true);
            break;
        case etw_process_event_kind::STOP:
            handle_stop(evt);
            break;
        case etw_process_event_kind::EVENTS_LOST:
            handle_lost(evt);
            break;
    }
}

// --- SOCKET-layer fallback ---

prefetched_pid_chain process_tree_manager::prefetch_live_chain(DWORD pid, int max_depth) {
    prefetched_pid_chain out;
    if (pid == 0) return out;

    out.target_pid = pid;
    max_depth = std::clamp(max_depth, 1, 16);

    live_process_info first;
    if (!query_live_process(pid, first)) {
        out.target_live_psn = query_live_psn(pid);
        return out;
    }

    out.target_live_psn = first.psn;
    out.chain.reserve(static_cast<std::size_t>(max_depth));
    out.chain.push_back(std::move(first));

    for (int depth = 1; depth < max_depth; ++depth) {
        const DWORD parent = out.chain.back().parent_pid;
        if (parent == 0) break;
        bool seen = false;
        for (const auto& existing : out.chain) {
            if (existing.pid == parent) {
                seen = true;
                break;
            }
        }
        if (seen) break;

        live_process_info info;
        if (!query_live_process(parent, info)) break;
        out.chain.push_back(std::move(info));
    }
    return out;
}

bool process_tree_manager::resolve_pid_now(DWORD pid, const prefetched_pid_chain* prefetched) {
    if (pid == 0) return false;
    if (const uint32_t known = tree_.find_by_pid(pid); known != INVALID_IDX) {
        // Known PID, but is it the same process? ETW STOP arrives 1-2s late,
        // and a tight spawn loop recycles PIDs faster than that (seen: 1 in 30
        // fresh curls landed on a dead predecessor's entry and went direct).
        // One OpenProcess + PSN read per CONNECT settles it; when the process
        // cannot be opened we keep the entry we have.
        const uint64_t live_psn = (prefetched && prefetched->target_pid == pid)
            ? prefetched->target_live_psn
            : query_live_psn(pid);
        if (live_psn == INVALID_PSN || live_psn == tree_.at(known).psn) return true;
        PC_LOG_INFO("[TreeMgr] PID {} recycled before its ETW STOP arrived "
                    "(tree PSN={}, live PSN={}); re-resolving",
                    pid, tree_.at(known).psn, live_psn);
        // Fall through: the insert below tombstones the stale entry
        // (add_entry: same PID, different PSN).
    }

    // Everything below sits between the app's connect() and the caller writing
    // the PortTracker entry, and the outgoing SYN is not waiting for us. Every
    // microsecond spent here is a chance for the connection to escape
    // unredirected, so the whole path must stay free of anything O(tree).
    const auto t_begin = std::chrono::steady_clock::now();

    auto find_prefetched = [prefetched](DWORD target) -> const live_process_info* {
        if (!prefetched) return nullptr;
        for (const auto& item : prefetched->chain) {
            if (item.pid == target) return &item;
        }
        return nullptr;
    };

    // Walk up from the connecting process, collecting every ancestor the tree
    // doesn't know yet. The whole chain matters, not just the connecting PID:
    // git-remote-https.exe inherits its rule from git.exe, which was spawned
    // only ~200ms earlier and is therefore missing too. Rule inheritance tests
    // entry.parent_pid against each rule's matched set, so a parent inserted
    // after its child would leave the child classified as unmatched.
    static constexpr int kMaxChainDepth = 16;
    std::vector<live_process_info> chain;  // [0] = the connecting process
    chain.reserve(4);

    DWORD cursor = pid;
    for (int depth = 0; depth < kMaxChainDepth; ++depth) {
        live_process_info info;
        if (const auto* cached = find_prefetched(cursor)) {
            info = *cached;
        } else if (!query_live_process(cursor, info)) {
            break;
        }
        chain.push_back(std::move(info));

        const DWORD parent = chain.back().parent_pid;
        if (parent == 0) break;                               // no parent
        if (tree_.find_by_pid(parent) != INVALID_IDX) break;  // anchored in tree
        bool seen = false;
        for (const auto& existing : chain) {
            if (existing.pid == parent) {
                seen = true;
                break;
            }
        }
        if (seen) break;
        cursor = parent;
    }

    if (chain.empty()) {
        // Unopenable: already exited, PPL-protected, or a system pseudo-PID.
        // Same outcome as before this fallback existed.
        PC_LOG_DEBUG("[TreeMgr] Sync-resolve failed PID={}", pid);
        return false;
    }

    // Parent PSN for the topmost ancestor we resolved.
    uint64_t    top_parent_psn = ROOT_PSN_SENTINEL;
    const DWORD top_parent_pid = chain.back().parent_pid;
    if (top_parent_pid != 0) {
        live_process_info ancestor;
        bool got_ancestor = false;
        if (const auto* cached = find_prefetched(top_parent_pid)) {
            ancestor = *cached;
            got_ancestor = true;
        } else {
            got_ancestor = query_live_process(top_parent_pid, ancestor);
        }
        if (got_ancestor) {
            // Alive, so its real PSN is authoritative. If the tree has no entry
            // under that PSN, link_or_orphan parks the child and the parent's
            // own ETW START drains it later.
            top_parent_psn = ancestor.psn;
        } else {
            // Gone. A tree entry under this PID is trustworthy only if it was
            // created before our child was -- otherwise the PID was recycled
            // and that entry belongs to an unrelated process.
            uint32_t pidx = tree_.find_by_pid(top_parent_pid);
            if (pidx != INVALID_IDX &&
                CompareFileTime(&tree_.at(pidx).create_time,
                                &chain.back().create_time) <= 0) {
                top_parent_psn = tree_.at(pidx).psn;
            }
        }
    }

    // Insert top-down so every on_process_start sees a parent that is already
    // present and classified. Reusing handle_start_or_rundown keeps a single
    // insertion path: idempotency, PID-reuse tombstoning, linkage, orphan
    // draining, rule matching and the UI push all behave exactly as for ETW.
    //
    // The push cost is not new. Each of these processes would have produced the
    // same immediate push when its ETW START landed ~1.5s later; that START is
    // now an idempotent no-op, so the total number of pushes is unchanged and
    // only their timing moves earlier.
    for (size_t i = chain.size(); i-- > 0;) {
        const live_process_info& info = chain[i];
        if (!info.image_path.empty()) {
            info_cache_.seed_image_path(info.pid, info.psn, info.image_path);
        }

        etw_process_event evt{};
        evt.kind        = etw_process_event_kind::START;
        evt.pid         = info.pid;
        evt.psn         = info.psn;
        evt.parent_pid  = info.parent_pid;
        evt.parent_psn  = (i + 1 < chain.size()) ? chain[i + 1].psn : top_parent_psn;
        evt.create_time = info.create_time;
        evt.image_name  = info.name;
        evt.received_at = std::chrono::steady_clock::now();

        // notify=false: the UI push is a full projection refresh + serialize of
        // the whole tree. Running it here, once per inserted ancestor, is what
        // pushed the tracker write tens of milliseconds past the SYN.
        handle_start_or_rundown(evt, /*is_rundown=*/false, /*notify=*/false);
    }

    const uint32_t idx = tree_.find_by_pid(pid);
    if (idx == INVALID_IDX) return false;

    // Hand the UI one coalesced update, and do it on a later strand turn so the
    // caller can finish writing the PortTracker entry first.
    asio::post(strand_, [this]() {
        notify_tree_changed("sync_resolve", push_urgency::batched);
    });

    const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                std::chrono::steady_clock::now() - t_begin).count();
    if (elapsed_us >= 5000) {
        PC_LOG_INFO("[TreeMgr] Sync-resolved PID={} name='{}' chain={} proxied={} in {}us",
                    pid, tree_.at(idx).name_u8, chain.size(),
                    tree_.at(idx).is_proxied(), elapsed_us);
    } else {
        PC_LOG_DEBUG("[TreeMgr] Sync-resolved PID={} name='{}' chain={} proxied={} in {}us",
                     pid, tree_.at(idx).name_u8, chain.size(),
                     tree_.at(idx).is_proxied(), elapsed_us);
    }
    return true;
}

void process_tree_manager::handle_start_or_rundown(const etw_process_event& evt, bool is_rundown,
                                                   bool notify) {
    // 1. Idempotency: same (pid, psn) already known -> skip. Common during
    //    capture_state (rundown of a process whose Start we already saw)
    //    and after lost+recovery cycles.
    if (tree_.find_by_pid_psn(evt.pid, evt.psn) != INVALID_IDX) {
        return;
    }

    // 2. add_entry handles PID-reuse internally: if pid exists with a
    //    different PSN, it tombstones the old before installing new.
    //    Drop the old (pid, psn) from rule match / exclusion / info cache
    //    state right away so stale entries do not accumulate if STOP is lost.
    if (const uint32_t old_idx = tree_.find_by_pid(evt.pid); old_idx != INVALID_IDX) {
        const uint64_t old_psn = tree_.at(old_idx).psn;
        rules_.on_process_exit(evt.pid, old_psn);
        info_cache_.erase(evt.pid, old_psn);
    }
    uint32_t new_idx = tree_.add_entry(evt.pid, evt.parent_pid,
                                       evt.psn, evt.parent_psn,
                                       evt.create_time,
                                       evt.image_name.c_str());

    // 3. Parent linkage.
    link_or_orphan(new_idx, evt);

    // 4. Activate any orphans waiting for me as their parent.
    drain_orphans_for(evt.psn, new_idx);

    // 5. Rule engine + push.
    auto matched = rules_.on_process_start(tree_, new_idx);
    if (matched) {
        PC_LOG_DEBUG("[TreeMgr] Auto-matched: PID={} PSN={} rule='{}' group={}",
                     evt.pid, evt.psn, *matched, tree_.at(new_idx).group_id);
    }
    if (notify) {
        // Batched, not immediate: ETW delivers starts in bursts (a spawn loop's
        // events all land 1-2s later, together with their stops), and each
        // immediate push is a full refresh + ~40KB serialize on this strand.
        // Measured: a burst of those held a CONNECT decision past the 20ms
        // SYN-parking watchdog. Users see a new process ~100ms later; user
        // actions (hijack, rules) still push immediately.
        notify_tree_changed(is_rundown ? "etw_rundown" : "etw_start",
                            push_urgency::batched);
    }
}

void process_tree_manager::handle_stop(const etw_process_event& evt) {
    // Drop any rule and metadata cache state tied to this exact (pid, psn).
    // Safe even if the PID was already recycled to a newer PSN: only the
    // matching pair is removed.
    rules_.on_process_exit(evt.pid, evt.psn);
    info_cache_.erase(evt.pid, evt.psn);

    // PSN verification: stale STOPs (after PID was recycled) silently
    // ignored — find_by_pid_psn returns INVALID_IDX when psn doesn't match.
    uint32_t idx = tree_.find_by_pid_psn(evt.pid, evt.psn);
    if (idx == INVALID_IDX) return;

    bool ok = tree_.tombstone(evt.pid, evt.psn);
    if (ok) {
        notify_tree_changed("etw_stop", push_urgency::batched);
    }
}

void process_tree_manager::handle_lost(const etw_process_event& evt) {
    PC_LOG_WARN("[TreeMgr] ETW EventsLost +{} cumulative={}",
                 evt.lost_count, evt.lost_cumulative);
    if (lost_pending_) return;  // already armed
    lost_pending_ = true;

    lost_debounce_timer_.expires_after(std::chrono::seconds(1));
    lost_debounce_timer_.async_wait(asio::bind_executor(strand_, [this](std::error_code ec) {
        lost_pending_ = false;
        if (ec) return;
        if (!started_) return;
        PC_LOG_INFO("[TreeMgr] Re-requesting capture_state after lost burst");
        if (etw_) etw_->request_rundown();
        // The rundown refills missing parents within ~2s; whatever is still
        // waiting after the max age had its parent's START lost for good.
        schedule_orphan_sweep(kOrphanMaxAge + std::chrono::seconds(1));
    }));
}

void process_tree_manager::link_or_orphan(uint32_t new_idx, const etw_process_event& evt) {
    if (evt.parent_psn == ROOT_PSN_SENTINEL || evt.parent_psn == INVALID_PSN) {
        tree_.mark_root(new_idx);
        return;
    }
    uint32_t parent_idx = tree_.find_by_pid_psn(evt.parent_pid, evt.parent_psn);
    if (parent_idx != INVALID_IDX) {
        tree_.attach_child(parent_idx, new_idx);
        return;
    }
    // Parent absent: the entry stays a root and waits, keyed by its own
    // (pid, psn) so a later compaction cannot redirect the attach.
    const auto& e = tree_.at(new_idx);
    if (!orphans_.park(evt.parent_psn, e.pid, e.psn, std::chrono::steady_clock::now()) &&
        orphans_.dropped() % 1024 == 1) {
        PC_LOG_WARN("[TreeMgr] Orphan registry full ({}); PID={} stays a root",
                    orphans_.cap(), e.pid);
    }
}

void process_tree_manager::drain_orphans_for(uint64_t psn, uint32_t parent_idx) {
    // Children resolve through find_by_pid_psn: one that exited or whose PID
    // was recycled in the meantime is skipped.
    orphans_.drain(tree_, psn, parent_idx);
}

void process_tree_manager::schedule_orphan_sweep(std::chrono::milliseconds delay) {
    orphan_sweep_timer_.expires_after(delay);
    orphan_sweep_timer_.async_wait(asio::bind_executor(strand_, [this](std::error_code ec) {
        if (ec) return;
        if (!started_) return;
        if (orphans_.size() > 0) {
            const auto live = orphans_.expire(
                tree_, std::chrono::steady_clock::now() - kOrphanMaxAge);
            if (live > 0) {
                PC_LOG_INFO("[TreeMgr] Orphan sweep: {} children left as roots "
                            "(parent never arrived), {} still waiting", live, orphans_.size());
            }
        }
        schedule_orphan_sweep(kOrphanSweepPeriod);
    }));
}

void process_tree_manager::count_rundown_coverage(std::size_t& live,
                                                  std::size_t& missing) const {
    live = missing = 0;
    std::vector<DWORD> pids(4096);
    for (int i = 0; i < 4; ++i) {
        DWORD bytes = 0;
        if (!K32EnumProcesses(pids.data(), static_cast<DWORD>(pids.size() * sizeof(DWORD)), &bytes)) {
            return;  // unknown: treat as covered
        }
        const std::size_t n = bytes / sizeof(DWORD);
        if (n < pids.size()) { pids.resize(n); break; }
        pids.resize(pids.size() * 2);
    }
    for (DWORD pid : pids) {
        if (pid == 0) continue;  // Idle has no ProcessRundown
        ++live;
        if (tree_.find_by_pid(pid) == INVALID_IDX) ++missing;
    }
}

void process_tree_manager::schedule_rundown_grace(std::chrono::milliseconds delay) {
    // capture_state issuance returns immediately, but the kernel takes ~2s
    // to enumerate live processes and emit ProcessRundown events. The grace
    // timer must be long enough to outlast that delay so any cross-event
    // ordering quirks (child before parent inside the rundown stream) get
    // resolved before we flush surviving orphans to root. 5s is comfortably
    // above the observed 2s envelope on a typical box.
    rundown_grace_timer_.expires_after(delay);
    rundown_grace_timer_.async_wait(asio::bind_executor(strand_, [this](std::error_code ec) {
        if (ec) return;
        if (!started_) return;

        // Anything still in orphans_ post-rundown means the parent was
        // lost (process died between rundown enumeration and our event,
        // or its Start was dropped pre-startup). Flush to root so the
        // tree remains reachable from get_roots().
        // Parked children are already roots; forgetting them is the flush.
        const std::size_t flushed = orphans_.expire_all(tree_);
        if (flushed > 0) {
            PC_LOG_INFO("[TreeMgr] Rundown grace: {} orphans flushed to root", flushed);
            notify_tree_changed("rundown_grace", push_urgency::batched);
        } else {
            PC_LOG_INFO("[TreeMgr] Rundown grace: no orphans (clean tree, {} alive)",
                         tree_.alive_count());
        }

        // Coverage check. Observed on CI (2026-11-06): CAPTURE_STATE issued
        // ~1ms after StartTrace, before ProcessTrace attached the real-time
        // consumer; the kernel dropped nearly the whole rundown without any
        // EventsLost on our side, and the tree stayed at ~20 processes (only
        // what the SOCKET-layer sync-resolve inserted) for the whole session.
        // Compare against the OS PID list and re-issue capture_state when
        // the tree is clearly short. Rundown is idempotent per (pid, psn),
        // so a re-issue only fills gaps. The slack covers processes born or
        // exited inside the ETW latency window.
        std::size_t live = 0, missing = 0;
        count_rundown_coverage(live, missing);
        constexpr int kMaxRundownAttempts = 5;
        const bool short_tree = missing > 8 && missing * 5 > live;  // >20% absent
        if (short_tree && rundown_attempts_ < kMaxRundownAttempts && etw_) {
            ++rundown_attempts_;
            PC_LOG_WARN("[TreeMgr] Rundown incomplete: {} of {} live processes missing "
                        "from tree; re-issuing capture_state (attempt {}/{})",
                        missing, live, rundown_attempts_, kMaxRundownAttempts);
            etw_->request_rundown();
            schedule_rundown_grace(std::chrono::seconds(3));
            return;
        }
        if (short_tree) {
            PC_LOG_WARN("[TreeMgr] Rundown still incomplete after {} attempts: "
                        "{} of {} live processes missing", rundown_attempts_, missing, live);
        } else {
            PC_LOG_INFO("[TreeMgr] Rundown verified: {} live, {} missing, {} in tree "
                        "(attempts={})", live, missing, tree_.alive_count(), rundown_attempts_);
        }
        tree_ready_ = true;
        // Deliver the verified complete tree to any already-connected UI
        // (guards against an early `ready` handshake or reload racing rundown).
        notify_tree_changed("rundown_verified", push_urgency::immediate);
    }));
}

} // namespace clew::domain
