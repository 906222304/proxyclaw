#include "services/stats_service.hpp"

#include <cstdint>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "domain/process_tree_manager.hpp"

namespace clew {

stats_service::stats_service(strand_bound_manager& exec, std::function<nlohmann::json()> traffic)
    : exec_(exec), traffic_(std::move(traffic)) {}

nlohmann::json stats_service::get_stats() const {
    auto j = exec_.query([](const domain::process_tree_manager& m) -> nlohmann::json {
        nlohmann::json out;
        out["hijacked_pids"]    = m.rules().get_hijacked_pids(m.tree()).size();
        out["auto_rules_count"] = m.rules().auto_rules().size();
        // Harness readiness signal: initial rundown verified against the OS
        // process list (see process_tree_manager::schedule_rundown_grace).
        out["tree_ready"]       = m.is_tree_ready();
        out["process_count"]    = m.tree().alive_count();
        out["tree_entries"]     = m.tree().entries().size();
        // Routing configuration version stamped into each decision record.
        out["config_version"]   = m.rules().config_version();
        const auto cs = m.info_cache().stats();
        out["process_info_cache"] = {
            {"entries",        cs.entries},
            {"capacity",       cs.capacity},
            {"peak",           cs.peak},
            {"hits",           cs.hits},
            {"misses",         cs.misses},
            {"psn_mismatches", cs.psn_mismatches},
            {"evictions",      cs.evictions},
            {"erased_on_exit", cs.erased_on_exit},
        };
        return out;
    });
    if (traffic_) {
        auto t = traffic_();
        // CONNECTs to IPv6 remotes make no port decision in the SOCKET
        // layers (ipv6.mode decides per flow). Surfaced top-level for the UI.
        const auto count = [&t](const char* layer) -> std::uint64_t {
            if (!t.contains(layer)) return 0;
            return t[layer].value("ipv6_unmanaged", std::uint64_t{0});
        };
        j["ipv6_unmanaged"] = {{"tcp", count("socket")}, {"udp", count("udp_socket")}};
        // ipv6.mode = block: TCP connects refused (SOCKET verdicts) and UDP
        // datagrams dropped, for proxied processes.
        const auto blocked = [&t](const char* layer) -> std::uint64_t {
            if (!t.contains(layer)) return 0;
            return t[layer].value("ipv6_blocked", std::uint64_t{0});
        };
        j["ipv6_blocked"] = {{"tcp", blocked("socket")}, {"udp", blocked("udp_socket")}};
        // ipv6.mode = proxy: TCP connects handed to the IPv6 acceptor and UDP
        // datagrams handed to the relay (SOCKS5 ATYP 4).
        const auto proxied = [&t](const char* layer) -> std::uint64_t {
            if (!t.contains(layer)) return 0;
            return t[layer].value("ipv6_proxied", std::uint64_t{0});
        };
        j["ipv6_proxied"] = {{"tcp", proxied("socket")}, {"udp", proxied("udp_socket")}};
        if (t.contains("ipv6")) j["ipv6"] = t["ipv6"];
        if (t.contains("dns")) j["dns"] = t["dns"];
        if (t.contains("dns_resolver")) j["dns_resolver"] = t["dns_resolver"];
        if (t.contains("interception")) j["interception"] = t["interception"];
        if (t.contains("decisions")) j["decisions"] = t["decisions"];
        if (t.contains("perf")) j["perf"] = t["perf"];
        if (t.contains("limits")) j["limits"] = t["limits"];
        j["tcp_syn_parking"] = std::move(t);
    }
    return j;
}

nlohmann::json stats_service::get_env() {
    auto read_env = [](const char* name) -> std::string {
        DWORD size = GetEnvironmentVariableA(name, nullptr, 0);
        if (size == 0) return {};
        std::string buf(size - 1, '\0');
        GetEnvironmentVariableA(name, buf.data(), size);
        return buf;
    };

    nlohmann::json j;
    j["HTTP_PROXY"]  = read_env("HTTP_PROXY");
    j["HTTPS_PROXY"] = read_env("HTTPS_PROXY");
    j["NO_PROXY"]    = read_env("NO_PROXY");
    j["http_proxy"]  = read_env("http_proxy");
    j["https_proxy"] = read_env("https_proxy");
    j["no_proxy"]    = read_env("no_proxy");
    return j;
}

} // namespace clew
