#pragma once

// DnsManager: orchestrates adapter-free transparent system DNS anti-pollution
// (WinDivert interception of Windows Dnscache UDP:53) and one-time startup
// crash recovery for legacy v0.18 `dns_state.json` backups.
//
// Design (v0.19 #3):
// - Never modifies Windows network adapter DNS settings (zero crash residue).
// - Legacy `dns.mode = "forwarder"` migrates smoothly to `"transparent"`.
// - Enabling/disabling toggles WinDivert Dnscache UDP:53 interception via
//   `transparent_handler_`. Built-in LAN and user `dns.bypass_suffixes` bypass
//   direct to local DNS; upstream proxy outage automatically fails open to
//   local DNS and raises `fallback = true` until a subsequent upstream query
//   succeeds (or config changes).
// - Legacy `dns_state.json` left by a pre-v0.19 crash is still restored once
//   at startup via `recover_crash_state()`.

#define ASIO_STANDALONE
#include <asio.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "config/types.hpp"
#include "core/log.hpp"
#include "core/system_dns.hpp"
#include "core/system_dns_observer.hpp"
#include "proxy/socks5_credentials.hpp"
#include "proxy/tcp_dns_upstream.hpp"
#include "transport/frontend_push_sink.hpp"

namespace clew {

// state: "off" | "running" | "failed".
// mode:  "transparent" (adapter-free WinDivert Dnscache interception).
// fallback: true while upstream proxy is unreachable and queries fail open to local DNS.
// error (failed only): "windivert_required" | "dnscache_not_found" | "mode_unsupported".
// recovery: "" (no prior crash file) | "recovered" | "failed".
struct DnsStatus {
    std::string state = "off";
    std::string mode = "transparent";
    bool        fallback = false;
    bool        tcp_only = false;
    std::string error;
    std::string recovery;
    uint32_t    dnscache_pid = 0;

    uint64_t    cache_hits = 0;
    uint64_t    proxied = 0;
    uint64_t    bypassed = 0;
    uint64_t    fallback_count = 0;

    nlohmann::json to_json() const {
        nlohmann::json j{
            {"state", state},
            {"mode", mode},
            {"fallback", fallback},
            {"tcp_only", tcp_only},
            {"cache_hits", cache_hits},
            {"proxied", proxied},
            {"bypassed", bypassed},
            {"fallback_count", fallback_count},
        };
        if (dnscache_pid != 0) j["dnscache_pid"] = dnscache_pid;
        if (!error.empty()) j["error"] = error;
        if (!recovery.empty()) j["recovery"] = recovery;
        return j;
    }

    // Discrete state comparison (used to avoid spamming frontend pushes on every counter tick).
    bool same_discrete_state(const DnsStatus& o) const {
        return state == o.state && mode == o.mode && fallback == o.fallback &&
               tcp_only == o.tcp_only && error == o.error && recovery == o.recovery &&
               dnscache_pid == o.dnscache_pid;
    }

    bool operator==(const DnsStatus&) const = default;
};

class DnsManager : public SystemDnsObserver {
public:
    using transparent_handler_t = std::function<void(bool enabled, uint32_t dnscache_pid)>;

    explicit DnsManager(asio::io_context& /*ioc*/,
                        std::filesystem::path state_file = "dns_state.json")
        : state_file_(std::move(state_file)) {}

    ~DnsManager() noexcept override {
        try { stop(); }
        catch (const std::exception& e) {
            PC_LOG_ERROR("[DNS-MGR] destructor caught: {}", e.what());
        } catch (...) {
            PC_LOG_ERROR("[DNS-MGR] destructor caught non-std exception");
        }
    }

    DnsManager(const DnsManager&) = delete;
    DnsManager& operator=(const DnsManager&) = delete;

    // Configure whether WinDivert UDP transparent interception is active in this
    // session (true in WinDivert mode when UDP layers opened, false in Hook mode).
    void set_transparent_available(bool available) {
        transparent_available_.store(available, std::memory_order_release);
    }

    // Callback invoked on enable/disable to arm or disarm WinDivert Dnscache tracking.
    void set_transparent_handler(transparent_handler_t fn) {
        std::lock_guard lk(handler_mu_);
        transparent_handler_ = std::move(fn);
    }

    // Called once at startup before applying config: if a legacy v0.18
    // `dns_state.json` exists, restore those adapters and remove the file.
    void recover_crash_state() {
        auto states = system_dns::load_state(state_file_);
        if (!states) return;
        PC_LOG_INFO("[DNS-MGR] Found legacy dns_state.json from previous session, restoring...");
        saved_states_ = std::move(*states);
        const bool all_restored = restore_legacy_system_dns();
        const std::string outcome = all_restored ? "recovered" : "failed";
        {
            std::lock_guard lk(status_mu_);
            recovery_ = outcome;
            status_.recovery = outcome;
        }
    }

    // Non-blocking apply: publish upstream immediately and hand toggle to worker.
    void request(const DnsConfig& cfg,
                 const std::string& proxy_host = {}, uint16_t proxy_port = 0,
                 socks5_credentials proxy_creds = {}) {
        (void)proxy_host;
        (void)proxy_port;
        (void)proxy_creds;
        publish_tcp_dns_upstream(cfg);
        {
            std::lock_guard lk(req_mu_);
            if (stopping_) return;
            pending_ = cfg;
            if (!worker_.joinable()) {
                worker_ = std::thread([this] { worker_loop(); });
            }
        }
        req_cv_.notify_one();
    }

    DnsStatus status() const {
        DnsStatus snap;
        {
            std::lock_guard lk(status_mu_);
            snap = status_;
        }
        snap.cache_hits     = cache_hits_.load(std::memory_order_relaxed);
        snap.proxied        = proxied_.load(std::memory_order_relaxed);
        snap.bypassed       = bypassed_.load(std::memory_order_relaxed);
        snap.fallback_count = fallback_count_.load(std::memory_order_relaxed);
        return snap;
    }

    // Push target for `dns_status` (the WebView2 host). Any thread.
    void set_sink(frontend_push_sink* sink) noexcept { sink_.store(sink); }
    void replay_to_frontend() {
        if (auto* sink = sink_.load()) sink->push("dns_status", status().to_json().dump());
    }

    // Apply config synchronously (worker thread, or unit tests).
    // Never mutates Windows NIC DNS settings.
    void apply(const DnsConfig& cfg,
               const std::string& proxy_host = {}, uint16_t proxy_port = 0,
               const socks5_credentials& proxy_creds = {}) {
        (void)proxy_host;
        (void)proxy_port;
        (void)proxy_creds;
        publish_tcp_dns_upstream(cfg);

        if (!cfg.enabled) {
            notify_transparent(false, 0);
            active_.store(false, std::memory_order_release);
            DnsStatus off;
            off.state = "off";
            off.mode = "transparent";
            set_status(std::move(off));
            return;
        }

        const bool mode_ok = cfg.mode.empty() ||
                             cfg.mode == "transparent" ||
                             cfg.mode == "forwarder";
        if (!mode_ok) {
            PC_LOG_WARN("[DNS-MGR] Unsupported DNS mode '{}'", cfg.mode);
            notify_transparent(false, 0);
            active_.store(false, std::memory_order_release);
            fail("mode_unsupported");
            return;
        }

        if (cfg.mode == "forwarder") {
            PC_LOG_INFO("[DNS-MGR] Migrating legacy dns.mode='forwarder' to adapter-free 'transparent'");
        }

        if (!transparent_available_.load(std::memory_order_acquire)) {
            PC_LOG_INFO("[DNS-MGR] Transparent system DNS requires WinDivert mode");
            notify_transparent(false, 0);
            active_.store(false, std::memory_order_release);
            fail("windivert_required");
            return;
        }

        const uint32_t pid = system_dns::query_dnscache_pid();
        if (pid == 0) {
            PC_LOG_WARN("[DNS-MGR] Windows Dnscache service PID not found; cannot enable transparent system DNS");
            notify_transparent(false, 0);
            active_.store(false, std::memory_order_release);
            fail("dnscache_not_found");
            return;
        }

        notify_transparent(true, pid);
        active_.store(true, std::memory_order_release);

        DnsStatus running;
        running.state = "running";
        running.mode = "transparent";
        running.fallback = false;
        running.dnscache_pid = pid;
        set_status(std::move(running));
        PC_LOG_INFO("[DNS-MGR] Transparent system DNS active (Dnscache PID={}, upstream={}:{}, adapter untouched)",
                    pid, cfg.upstream_host, cfg.upstream_port);
    }

    // SystemDnsObserver: invoked on WinDivert / Asio worker threads.
    void on_system_dns_cache_hit() override {
        cache_hits_.fetch_add(1, std::memory_order_relaxed);
    }

    void on_system_dns_proxied() override {
        proxied_.fetch_add(1, std::memory_order_relaxed);
        update_fallback(false);
    }

    void on_system_dns_bypassed() override {
        bypassed_.fetch_add(1, std::memory_order_relaxed);
    }

    void on_system_dns_fallback() override {
        fallback_count_.fetch_add(1, std::memory_order_relaxed);
        update_fallback(true);
    }

    // Clean shutdown: stop worker thread, disarm transparent interception once,
    // and release the callback so ~DnsManager() never invokes a destroyed owner.
    void stop() {
        sink_.store(nullptr);
        {
            std::lock_guard lk(req_mu_);
            stopping_ = true;
            pending_.reset();
        }
        req_cv_.notify_one();
        if (worker_.joinable()) worker_.join();
        active_.store(false, std::memory_order_release);
        transparent_handler_t fn;
        {
            std::lock_guard lk(handler_mu_);
            fn = std::exchange(transparent_handler_, {});
        }
        if (fn) fn(false, 0);
    }

private:
    void worker_loop() {
        for (;;) {
            DnsConfig cfg;
            {
                std::unique_lock lk(req_mu_);
                req_cv_.wait(lk, [this] { return stopping_ || pending_.has_value(); });
                if (stopping_) return;
                cfg = std::move(*pending_);
                pending_.reset();
            }
            try {
                apply(cfg);
            } catch (const std::exception& e) {
                PC_LOG_ERROR("[DNS-MGR] apply failed: {}", e.what());
                notify_transparent(false, 0);
                active_.store(false, std::memory_order_release);
                fail("dnscache_not_found");
            }
        }
    }

    void notify_transparent(bool enabled, uint32_t dnscache_pid) {
        transparent_handler_t fn;
        {
            std::lock_guard lk(handler_mu_);
            fn = transparent_handler_;
        }
        if (fn) fn(enabled, dnscache_pid);
    }

    void update_fallback(bool in_fallback) {
        if (!active_.load(std::memory_order_acquire)) return;
        DnsStatus pushed;
        bool changed = false;
        {
            std::lock_guard lk(status_mu_);
            if (status_.state != "running" || status_.fallback == in_fallback) return;
            status_.fallback = in_fallback;
            pushed = status_;
            changed = true;
        }
        if (changed) {
            if (in_fallback) {
                PC_LOG_WARN("[DNS-MGR] Upstream proxy unreachable; system DNS failing open to local DNS");
            } else {
                PC_LOG_INFO("[DNS-MGR] Upstream proxy recovered; system DNS back to proxied resolution");
            }
            pushed.cache_hits     = cache_hits_.load(std::memory_order_relaxed);
            pushed.proxied        = proxied_.load(std::memory_order_relaxed);
            pushed.bypassed       = bypassed_.load(std::memory_order_relaxed);
            pushed.fallback_count = fallback_count_.load(std::memory_order_relaxed);
            if (auto* sink = sink_.load()) sink->push("dns_status", pushed.to_json().dump());
        }
    }

    void set_status(DnsStatus st) {
        {
            std::lock_guard lk(status_mu_);
            if (st.recovery.empty() && !recovery_.empty()) st.recovery = recovery_;
            if (status_.same_discrete_state(st)) return;
            status_ = st;
        }
        PC_LOG_INFO("[DNS-MGR] status {}{}", st.state, st.error.empty() ? "" : " (" + st.error + ")");
        st.cache_hits     = cache_hits_.load(std::memory_order_relaxed);
        st.proxied        = proxied_.load(std::memory_order_relaxed);
        st.bypassed       = bypassed_.load(std::memory_order_relaxed);
        st.fallback_count = fallback_count_.load(std::memory_order_relaxed);
        if (auto* sink = sink_.load()) sink->push("dns_status", st.to_json().dump());
    }

    void fail(const char* why) {
        DnsStatus st;
        st.state = "failed";
        st.mode = "transparent";
        st.error = why;
        set_status(std::move(st));
    }

    // Proxied DNS upstream endpoint published lock-free for DnsResolver & TCP:53.
    void publish_tcp_dns_upstream(const DnsConfig& cfg) {
        const auto ep = tcp_dns::resolve(cfg.upstream_host, cfg.upstream_port);
        const auto prev = tcp_dns::current();
        tcp_dns::publish(ep);
        if (prev.ip == ep.ip && prev.port == ep.port && tcp_dns_logged_) return;
        tcp_dns_logged_ = true;
        if (ep.fallback) {
            PC_LOG_WARN("[DNS-MGR] dns.upstream_host '{}' is not a usable IPv4 address; "
                        "proxied DNS goes to 8.8.8.8:53", cfg.upstream_host);
        } else {
            PC_LOG_INFO("[DNS-MGR] Proxied DNS upstream -> {}:{}", cfg.upstream_host, ep.port);
        }
    }

    bool restore_legacy_system_dns() {
        if (saved_states_.empty()) {
            system_dns::delete_state(state_file_);
            return true;
        }
        std::vector<system_dns::InterfaceDnsState> failed;
        for (const auto& st : saved_states_) {
            if (system_dns::restore_interface_dns(st)) {
                PC_LOG_INFO("[DNS-MGR] Restored legacy DNS on {}: mode={} servers={}",
                            st.friendly_name, st.automatic ? "automatic" : "manual",
                            st.dns_servers.size());
            } else {
                failed.push_back(st);
            }
        }
        if (!failed.empty()) {
            saved_states_ = std::move(failed);
            PC_LOG_WARN("[DNS-MGR] Legacy DNS restore incomplete; keeping dns_state.json for retry");
            return false;
        }
        system_dns::delete_state(state_file_);
        saved_states_.clear();
        return true;
    }

    std::filesystem::path state_file_;
    std::atomic<bool> transparent_available_{true};
    std::atomic<bool> active_{false};

    std::mutex handler_mu_;
    transparent_handler_t transparent_handler_;

    std::mutex req_mu_;
    std::condition_variable req_cv_;
    std::optional<DnsConfig> pending_;
    bool stopping_ = false;
    std::thread worker_;

    mutable std::mutex status_mu_;
    DnsStatus status_;
    std::string recovery_;
    std::atomic<frontend_push_sink*> sink_{nullptr};

    std::atomic<uint64_t> cache_hits_{0};
    std::atomic<uint64_t> proxied_{0};
    std::atomic<uint64_t> bypassed_{0};
    std::atomic<uint64_t> fallback_count_{0};

    bool tcp_dns_logged_ = false;
    std::vector<system_dns::InterfaceDnsState> saved_states_;
};

} // namespace clew
