// Compile the production DnsManager against controlled Windows fakes.
// These tests never open sockets or change the machine's DNS settings.
#include "core/dns_manager.hpp"
#include <atomic>
#include <chrono>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

using clew::DnsConfig;
using clew::DnsManager;
namespace dns = clew::system_dns::fake;

#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr))                                                                               \
            throw std::runtime_error(std::string("CHECK failed at line ") +                        \
                                     std::to_string(__LINE__) + ": " #expr);                       \
    } while (false)

namespace {

using namespace std::chrono_literals;

struct TransparentRecorder {
    std::mutex mu;
    bool enabled = false;
    uint32_t pid = 0;
    int calls = 0;
    int delay_ms = 0;

    void on_toggle(bool en, uint32_t p) {
        if (delay_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        std::lock_guard lk(mu);
        enabled = en;
        pid = p;
        ++calls;
    }

    std::tuple<bool, uint32_t, int> snapshot() {
        std::lock_guard lk(mu);
        return {enabled, pid, calls};
    }
};

struct RecordingSink : clew::frontend_push_sink {
    std::mutex mu;
    std::vector<std::string> events;
    void push(std::string_view event, std::string body) override {
        std::lock_guard lk(mu);
        events.push_back(std::string(event) + " " + body);
    }
    std::vector<std::string> get() {
        std::lock_guard lk(mu);
        return events;
    }
};

DnsConfig enabled_cfg(std::string mode = "transparent") {
    DnsConfig cfg;
    cfg.enabled = true;
    cfg.mode = std::move(mode);
    return cfg;
}

void original_dns() {
    CHECK(dns::current.at("eth") == std::vector<std::string>{"192.168.50.1"});
    CHECK(dns::current.at("wifi") == std::vector<std::string>{"10.1.2.1"});
}

clew::DnsStatus wait_state(DnsManager& mgr, const std::string& state) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline) {
        auto st = mgr.status();
        if (st.state == state) return st;
        std::this_thread::sleep_for(5ms);
    }
    throw std::runtime_error("status never became " + state + " (is " + mgr.status().state + ")");
}

void enable_arms_transparent_without_touching_adapters() {
    dns::reset();
    asio::io_context ioc;
    DnsManager mgr(ioc);
    TransparentRecorder rec;
    mgr.set_transparent_handler([&](bool en, uint32_t pid) { rec.on_toggle(en, pid); });

    mgr.apply(enabled_cfg());
    auto [en, pid, calls] = rec.snapshot();
    CHECK(en);
    CHECK(pid == 4242);
    CHECK(calls == 1);
    CHECK(dns::sets == 0);
    CHECK(!dns::backup.has_value());
    original_dns();

    const auto st = mgr.status();
    CHECK(st.state == "running");
    CHECK(st.mode == "transparent");
    CHECK(!st.fallback);
    CHECK(st.dnscache_pid == 4242);
    CHECK(st.error.empty());

    const auto j = st.to_json();
    CHECK(j.at("state") == "running");
    CHECK(j.at("mode") == "transparent");
    CHECK(j.at("fallback") == false);
    CHECK(j.at("dnscache_pid") == 4242);

    mgr.apply(DnsConfig{});
    auto [en2, pid2, calls2] = rec.snapshot();
    CHECK(!en2);
    CHECK(pid2 == 0);
    CHECK(calls2 == 2);
    CHECK(mgr.status().state == "off");
    CHECK(dns::sets == 0);
    original_dns();
}

void legacy_forwarder_and_empty_mode_migrate_smoothly() {
    dns::reset();
    asio::io_context ioc;
    DnsManager mgr(ioc);
    TransparentRecorder rec;
    mgr.set_transparent_handler([&](bool en, uint32_t pid) { rec.on_toggle(en, pid); });

    mgr.apply(enabled_cfg("forwarder"));
    CHECK(mgr.status().state == "running");
    CHECK(mgr.status().mode == "transparent");
    CHECK(dns::sets == 0);

    mgr.apply(enabled_cfg(""));
    CHECK(mgr.status().state == "running");
    CHECK(mgr.status().mode == "transparent");
    CHECK(dns::sets == 0);
}

void failure_reasons_report_cleanly_and_disarm() {
    dns::reset();
    asio::io_context ioc;
    DnsManager mgr(ioc);
    TransparentRecorder rec;
    mgr.set_transparent_handler([&](bool en, uint32_t pid) { rec.on_toggle(en, pid); });

    // Unsupported mode.
    mgr.apply(enabled_cfg("unknown"));
    CHECK(mgr.status().state == "failed");
    CHECK(mgr.status().error == "mode_unsupported");
    CHECK(!std::get<0>(rec.snapshot()));

    // Hook mode / WinDivert unavailable.
    mgr.set_transparent_available(false);
    mgr.apply(enabled_cfg());
    CHECK(mgr.status().state == "failed");
    CHECK(mgr.status().error == "windivert_required");
    CHECK(!std::get<0>(rec.snapshot()));

    // Dnscache service missing / stopped.
    mgr.set_transparent_available(true);
    dns::dnscache_pid = 0;
    mgr.apply(enabled_cfg());
    CHECK(mgr.status().state == "failed");
    CHECK(mgr.status().error == "dnscache_not_found");
    CHECK(!std::get<0>(rec.snapshot()));

    // Recovers cleanly once Dnscache PID is present.
    dns::dnscache_pid = 7777;
    mgr.apply(enabled_cfg());
    CHECK(mgr.status().state == "running");
    CHECK(mgr.status().dnscache_pid == 7777);
    CHECK(std::get<0>(rec.snapshot()));
    CHECK(std::get<1>(rec.snapshot()) == 7777);
    CHECK(dns::sets == 0);
}

void observer_counters_and_fallback_transitions_push_only_on_state_change() {
    dns::reset();
    asio::io_context ioc;
    DnsManager mgr(ioc);
    RecordingSink sink;
    mgr.set_sink(&sink);

    mgr.apply(enabled_cfg());
    CHECK(sink.get().size() == 1);  // off -> running

    // Counter ticks alone must not spam frontend pushes.
    mgr.on_system_dns_cache_hit();
    mgr.on_system_dns_cache_hit();
    mgr.on_system_dns_bypassed();
    mgr.on_system_dns_proxied();
    CHECK(sink.get().size() == 1);

    // First fallback triggers a discrete transition push.
    mgr.on_system_dns_fallback();
    CHECK(mgr.status().fallback);
    CHECK(sink.get().size() == 2);
    CHECK(sink.get().back().find("\"fallback\":true") != std::string::npos);

    // Repeated fallbacks increment counter without re-pushing.
    mgr.on_system_dns_fallback();
    mgr.on_system_dns_fallback();
    CHECK(sink.get().size() == 2);

    // Upstream recovery clears fallback and pushes once.
    mgr.on_system_dns_proxied();
    CHECK(!mgr.status().fallback);
    CHECK(sink.get().size() == 3);
    CHECK(sink.get().back().find("\"fallback\":false") != std::string::npos);

    const auto st = mgr.status();
    CHECK(st.cache_hits == 2);
    CHECK(st.proxied == 2);
    CHECK(st.bypassed == 1);
    CHECK(st.fallback_count == 3);

    const auto j = st.to_json();
    CHECK(j.at("cache_hits") == 2);
    CHECK(j.at("proxied") == 2);
    CHECK(j.at("bypassed") == 1);
    CHECK(j.at("fallback_count") == 3);
}

void legacy_crash_recovery_restores_adapters_and_does_not_block_transparent_mode() {
    // Partial restore failure keeps dns_state.json and records recovery="failed",
    // yet adapter-free transparent mode can still run safely without touching NICs.
    dns::reset();
    dns::backup = dns::interfaces;
    dns::current["eth"] = {"127.0.0.2"};
    dns::current["wifi"] = {"127.0.0.2"};
    dns::restore_failures.insert("eth");

    asio::io_context ioc;
    DnsManager mgr(ioc);
    mgr.recover_crash_state();
    CHECK(dns::backup.has_value());
    CHECK(mgr.status().recovery == "failed");
    CHECK(dns::current.at("wifi") == std::vector<std::string>{"10.1.2.1"});
    mgr.apply(enabled_cfg());
    CHECK(mgr.status().state == "running");
    CHECK(mgr.status().recovery == "failed");
    CHECK(dns::sets == 0);

    // Clean recovery removes dns_state.json and records recovery="recovered".
    dns::reset();
    dns::backup = dns::interfaces;
    dns::current["eth"] = {"127.0.0.2"};
    dns::current["wifi"] = {"127.0.0.2"};
    DnsManager mgr2(ioc);
    mgr2.recover_crash_state();
    CHECK(!dns::backup.has_value());
    CHECK(mgr2.status().recovery == "recovered");
    original_dns();
}

void async_request_coalescing_and_stop_disarms() {
    dns::reset();
    asio::io_context ioc;
    TransparentRecorder rec;
    rec.delay_ms = 120;
    {
        DnsManager mgr(ioc);
        mgr.set_transparent_handler([&](bool en, uint32_t pid) { rec.on_toggle(en, pid); });
        const auto t0 = std::chrono::steady_clock::now();
        mgr.request(enabled_cfg());
        CHECK(std::chrono::steady_clock::now() - t0 < 80ms);

        std::this_thread::sleep_for(30ms);
        auto a = enabled_cfg();
        a.upstream_host = "1.1.1.1";
        mgr.request(a);
        auto b = enabled_cfg();
        b.upstream_host = "9.9.9.9";
        mgr.request(b);

        wait_state(mgr, "running");
        std::this_thread::sleep_for(300ms);
        // First apply + coalesced newest apply (middle one dropped).
        CHECK(std::get<2>(rec.snapshot()) == 2);

        mgr.stop();
        const int calls_after_stop = std::get<2>(rec.snapshot());
        CHECK(!std::get<0>(rec.snapshot()));
        // Second stop() and destructor must never invoke the cleared handler
        // (guards against ~DnsManager() touching already-destroyed app members).
        mgr.stop();
        CHECK(std::get<2>(rec.snapshot()) == calls_after_stop);
        // Requests after stop are ignored.
        mgr.request(enabled_cfg());
    }
    CHECK(!std::get<0>(rec.snapshot()));
    CHECK(std::get<2>(rec.snapshot()) == 3);  // 2 applies + 1 stop disarm; 0 from ~DnsManager()
}

void upstream_host_publishes_to_tcp_dns_upstream() {
    dns::reset();
    asio::io_context ioc;
    DnsManager mgr(ioc);
    auto cfg = enabled_cfg();
    cfg.upstream_host = "1.1.1.1";
    cfg.upstream_port = 5353;
    mgr.apply(cfg);
    const auto ep = clew::tcp_dns::current();
    CHECK(ep.ip == 0x01010101u);
    CHECK(ep.port == 5353);
    CHECK(!ep.fallback);
}

} // namespace

int main() {
    const std::pair<const char*, void (*)()> cases[] = {
        {"enable arms transparent without touching adapters",
         enable_arms_transparent_without_touching_adapters},
        {"legacy forwarder and empty mode migrate smoothly",
         legacy_forwarder_and_empty_mode_migrate_smoothly},
        {"failure reasons report cleanly and disarm", failure_reasons_report_cleanly_and_disarm},
        {"observer counters and fallback push only on transitions",
         observer_counters_and_fallback_transitions_push_only_on_state_change},
        {"legacy crash recovery restores adapters and allows transparent mode",
         legacy_crash_recovery_restores_adapters_and_does_not_block_transparent_mode},
        {"async request coalescing and stop disarms", async_request_coalescing_and_stop_disarms},
        {"upstream host publishes to tcp_dns upstream", upstream_host_publishes_to_tcp_dns_upstream},
    };
    int failures = 0;
    for (const auto& [name, test] : cases) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& e) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << e.what() << '\n';
        }
    }
    return failures ? 1 : 0;
}
