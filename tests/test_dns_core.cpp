#include "core/dns_cache.hpp"
#include "core/dns_policy.hpp"
#include "core/dns_wire.hpp"
#include "core/ip_family.hpp"

#ifdef _WIN32
#include "config/types.hpp"
#include "rules/policy_table.hpp"
#include "rules/traffic_filter.hpp"
#include "udp/udp_port_tracker.hpp"
#endif

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x))                                                                                  \
            throw std::runtime_error(std::string("CHECK failed at line ") +                        \
                                     std::to_string(__LINE__) + ": " #x);                          \
    } while (false)

namespace {

using bytes = std::vector<uint8_t>;

void push_u16(bytes& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void push_u32(bytes& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

bytes build_a_response(uint16_t id, std::string_view name, uint32_t ip_host, uint32_t ttl,
                       uint32_t second_ip = 0, uint32_t second_ttl = 0) {
    bytes q = clew::dns_wire::build_query(name, clew::dns_wire::kTypeA, id);
    bytes r = q;
    r[2] = 0x81;  // QR=1, RD=1
    r[3] = 0x80;  // RA=1, RCODE=0
    const uint16_t ancount = second_ip != 0 ? 2 : 1;
    r[6] = 0;
    r[7] = static_cast<uint8_t>(ancount);
    auto append_a = [&](uint32_t ip, uint32_t rr_ttl) {
        r.push_back(0xC0);
        r.push_back(12);
        push_u16(r, clew::dns_wire::kTypeA);
        push_u16(r, clew::dns_wire::kClassIN);
        push_u32(r, rr_ttl);
        push_u16(r, 4);
        push_u32(r, ip);
    };
    append_a(ip_host, ttl);
    if (second_ip != 0) append_a(second_ip, second_ttl);
    return r;
}

bytes build_aaaa_response(uint16_t id, std::string_view name,
                          const std::array<uint8_t, 16>& ip6, uint32_t ttl) {
    bytes q = clew::dns_wire::build_query(name, clew::dns_wire::kTypeAAAA, id);
    bytes r = q;
    r[2] = 0x81;
    r[3] = 0x80;
    r[6] = 0;
    r[7] = 1;
    r.push_back(0xC0);
    r.push_back(12);
    push_u16(r, clew::dns_wire::kTypeAAAA);
    push_u16(r, clew::dns_wire::kClassIN);
    push_u32(r, ttl);
    push_u16(r, 16);
    r.insert(r.end(), ip6.begin(), ip6.end());
    return r;
}

bytes build_nxdomain_with_soa(uint16_t id, std::string_view name, uint32_t rr_ttl, uint32_t soa_min) {
    bytes q = clew::dns_wire::build_query(name, clew::dns_wire::kTypeA, id);
    bytes r = q;
    r[2] = 0x81;
    r[3] = 0x83;  // NXDOMAIN (rcode=3)
    r[8] = 0;
    r[9] = 1;     // NSCOUNT=1
    r.push_back(0xC0);
    r.push_back(12);
    push_u16(r, clew::dns_wire::kTypeSOA);
    push_u16(r, clew::dns_wire::kClassIN);
    push_u32(r, rr_ttl);
    push_u16(r, 22);
    r.push_back(0);  // mname
    r.push_back(0);  // rname
    push_u32(r, 1);
    push_u32(r, 3600);
    push_u32(r, 600);
    push_u32(r, 86400);
    push_u32(r, soa_min);
    return r;
}

void test_dns_wire_extensions() {
    auto q = clew::dns_wire::build_query("WWW.Example.COM.", clew::dns_wire::kTypeA, 0x4321);
    CHECK(!q.empty());
    CHECK(clew::dns_wire::u16(q.data()) == 0x4321);
    auto qi = clew::dns_wire::parse_first_question(q);
    CHECK(qi.has_value());
    CHECK(qi->qname == "www.example.com");
    CHECK(qi->qtype == clew::dns_wire::kTypeA);
    CHECK(qi->qclass == clew::dns_wire::kClassIN);
    CHECK(qi->qdcount == 1);

    // Invalid names rejected by build_query.
    CHECK(clew::dns_wire::build_query("", clew::dns_wire::kTypeA, 1).empty());
    CHECK(clew::dns_wire::build_query("a..b", clew::dns_wire::kTypeA, 1).empty());
    CHECK(clew::dns_wire::build_query(std::string(64, 'a') + ".com", clew::dns_wire::kTypeA, 1).empty());

    // Positive TTL extraction: picks minimum across answers and clamps.
    auto r_a = build_a_response(0x4321, "example.com", 0x5DB8D822u, 600, 0x01010101u, 120);
    CHECK(clew::dns_wire::extract_cache_ttl(r_a) == 120);
    auto r_clamped_hi = build_a_response(1, "example.com", 0x01010101u, 86400);
    CHECK(clew::dns_wire::extract_cache_ttl(r_clamped_hi) == 300);
    auto r_clamped_lo = build_a_response(1, "example.com", 0x01010101u, 2);
    CHECK(clew::dns_wire::extract_cache_ttl(r_clamped_lo) == 5);
    auto r_zero_ttl = build_a_response(1, "example.com", 0x01010101u, 0);
    CHECK(clew::dns_wire::extract_cache_ttl(r_zero_ttl) == 0);

    // Truncated or error responses must not be cached.
    auto r_tc = r_a;
    r_tc[2] |= 0x02;
    CHECK(clew::dns_wire::extract_cache_ttl(r_tc) == 0);
    auto r_sf = clew::dns_wire::empty_response(q, 2);
    CHECK(clew::dns_wire::extract_cache_ttl(r_sf) == 0);
    CHECK(clew::dns_wire::extract_cache_ttl(q) == 0);  // QR=0 query

    // Negative caching via SOA min(rr_ttl, soa_min), clamped to [5, 60].
    auto r_nx = build_nxdomain_with_soa(0x1111, "missing.example", 90, 45);
    CHECK(clew::dns_wire::extract_cache_ttl(r_nx) == 45);
    auto r_nx_hi = build_nxdomain_with_soa(0x1111, "missing.example", 300, 180);
    CHECK(clew::dns_wire::extract_cache_ttl(r_nx_hi) == 60);
    auto r_nx_zero = build_nxdomain_with_soa(0x1111, "missing.example", 10, 0);
    CHECK(clew::dns_wire::extract_cache_ttl(r_nx_zero) == 0);

    // extract_ips for IPv4, IPv6, and NXDOMAIN.
    auto ips4 = clew::dns_wire::extract_ips(r_a);
    CHECK(ips4.has_value());
    CHECK(ips4->rcode == 0);
    CHECK(ips4->ipv4_host.size() == 2);
    CHECK(ips4->ipv4_host[0] == 0x5DB8D822u);
    CHECK(ips4->ipv4_host[1] == 0x01010101u);
    CHECK(ips4->ipv6.empty());
    CHECK(ips4->ttl_sec == 120);

    const std::array<uint8_t, 16> v6 = {0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
                                        0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46};
    auto r_aaaa = build_aaaa_response(0x2222, "example.com", v6, 42);
    auto ips6 = clew::dns_wire::extract_ips(r_aaaa);
    CHECK(ips6.has_value());
    CHECK(ips6->rcode == 0);
    CHECK(ips6->ipv4_host.empty());
    CHECK(ips6->ipv6.size() == 1 && ips6->ipv6[0] == v6);
    CHECK(ips6->ttl_sec == 42);

    auto ips_nx = clew::dns_wire::extract_ips(r_nx);
    CHECK(ips_nx.has_value());
    CHECK(ips_nx->rcode == 3);
    CHECK(ips_nx->ipv4_host.empty() && ips_nx->ipv6.empty());

    // Bounded parser fuzzing on random bytes.
    std::mt19937 rng(20260401);
    for (int i = 0; i < 5000; ++i) {
        bytes buf(rng() % 256);
        for (auto& b : buf) b = static_cast<uint8_t>(rng());
        (void)clew::dns_wire::parse_first_question(buf);
        (void)clew::dns_wire::extract_cache_ttl(buf);
        (void)clew::dns_wire::extract_ips(buf);
    }
    std::cout << "PASS dns_wire extensions (build_query, parse_first_question, TTL, extract_ips)\n";
}

void test_dns_policy() {
    clew::DnsPolicy policy;
    CHECK(policy.is_bypassed(""));
    CHECK(policy.is_bypassed("localhost"));
    CHECK(policy.is_bypassed("my-nas"));
    CHECK(policy.is_bypassed("printer.LOCAL."));
    CHECK(policy.is_bypassed("router.lan"));
    CHECK(policy.is_bypassed("nas.home.arpa"));
    CHECK(policy.is_bypassed("svc.internal"));
    CHECK(policy.is_bypassed("host.localdomain"));
    CHECK(policy.is_bypassed("1.1.168.192.in-addr.arpa"));
    CHECK(policy.is_bypassed("1.0.0.0.ip6.arpa"));

    CHECK(!policy.is_bypassed("example.com"));
    CHECK(!policy.is_bypassed("google.com"));
    CHECK(!policy.is_bypassed("mylocal.com"));
    CHECK(!policy.is_bypassed("foo.land"));
    CHECK(!policy.is_bypassed("notinternal.org"));

    policy.set_bypass_suffixes({" *.CORP.EXAMPLE ", ".intra.net.", "  ", "*", "dev.test"});
    CHECK(policy.is_bypassed("corp.example"));
    CHECK(policy.is_bypassed("api.corp.example"));
    CHECK(policy.is_bypassed("sub.api.CORP.EXAMPLE."));
    CHECK(!policy.is_bypassed("mycorp.example"));
    CHECK(policy.is_bypassed("wiki.intra.net"));
    CHECK(policy.is_bypassed("dev.test"));
    CHECK(!policy.is_bypassed("example.com"));

    policy.set_bypass_suffixes({"only.localtest"});
    CHECK(!policy.is_bypassed("api.corp.example"));
    CHECK(policy.is_bypassed("a.only.localtest"));
    CHECK(policy.is_bypassed("router.lan"));

    // Exact-match internal bypass hosts (e.g. SOCKS5 proxy domain names for
    // anti-loop safety under transparent Dnscache interception).
    policy.set_bypass_hosts({"PROXY.EXAMPLE.COM.", "  socks.corp.net  "});
    CHECK(policy.is_bypassed("proxy.example.com"));
    CHECK(policy.is_bypassed("PROXY.EXAMPLE.COM."));
    CHECK(policy.is_bypassed("socks.corp.net"));
    CHECK(!policy.is_bypassed("sub.proxy.example.com"));
    CHECK(!policy.is_bypassed("example.com"));
    policy.set_bypass_hosts({});
    CHECK(!policy.is_bypassed("proxy.example.com"));

    std::cout << "PASS DnsPolicy built-in, custom suffix, and exact host matching\n";
}

void test_dns_cache() {
    using clock = clew::DnsCache::clock;
    clew::DnsCache cache(/*capacity=*/3, /*max_ttl_sec=*/300);
    const auto t0 = clock::now();

    const clew::DnsCacheKey k_g0{0, "example.com", clew::dns_wire::kTypeA, clew::dns_wire::kClassIN};
    const clew::DnsCacheKey k_g1{1, "example.com", clew::dns_wire::kTypeA, clew::dns_wire::kClassIN};
    const auto r0 = build_a_response(0xAAAA, "example.com", 0x01020304u, 60);
    const auto r1 = build_a_response(0xBBBB, "example.com", 0x05060708u, 60);

    CHECK(!cache.lookup(k_g0, 0x1111, t0).has_value());
    cache.put(k_g0, r0, 60, t0);
    cache.put(k_g1, r1, 60, t0);

    auto hit0 = cache.lookup(k_g0, 0x1234, t0 + std::chrono::seconds(10));
    auto hit1 = cache.lookup(k_g1, 0x5678, t0 + std::chrono::seconds(10));
    CHECK(hit0.has_value() && hit1.has_value());
    CHECK(clew::dns_wire::u16(hit0->data()) == 0x1234);
    CHECK(clew::dns_wire::u16(hit1->data()) == 0x5678);
    CHECK(clew::dns_wire::extract_ips(*hit0)->ipv4_host[0] == 0x01020304u);
    CHECK(clew::dns_wire::extract_ips(*hit1)->ipv4_host[0] == 0x05060708u);

    CHECK(!cache.lookup(k_g0, 0x9999, t0 + std::chrono::seconds(61)).has_value());

    cache.clear();
    const clew::DnsCacheKey ka{0, "a.test", 1, 1};
    const clew::DnsCacheKey kb{0, "b.test", 1, 1};
    const clew::DnsCacheKey kc{0, "c.test", 1, 1};
    const clew::DnsCacheKey kd{0, "d.test", 1, 1};
    cache.put(ka, r0, 60, t0);
    cache.put(kb, r0, 60, t0);
    cache.put(kc, r0, 60, t0);
    CHECK(cache.lookup(ka, 1, t0).has_value());
    cache.put(kd, r0, 60, t0);
    CHECK(cache.lookup(ka, 1, t0).has_value());
    CHECK(!cache.lookup(kb, 1, t0).has_value());
    CHECK(cache.lookup(kc, 1, t0).has_value());
    CHECK(cache.lookup(kd, 1, t0).has_value());

    const auto st = cache.stats();
    CHECK(st.capacity == 3);
    CHECK(st.entries == 3);
    CHECK(st.peak == 3);
    CHECK(st.evictions == 1);
    CHECK(st.hits >= 5);
    CHECK(st.misses >= 3);

    std::cout << "PASS DnsCache group isolation, TXID stamping, TTL expiry, and LRU eviction\n";
}

void test_dns_interceptable() {
    CHECK(!clew::is_v4_dns_interceptable(0x00000000u));  // 0.0.0.0
    CHECK(!clew::is_v4_dns_interceptable(0x7F000001u));  // 127.0.0.1
    CHECK(!clew::is_v4_dns_interceptable(0x7F000002u));  // 127.0.0.2
    CHECK(!clew::is_v4_dns_interceptable(0xE00000FBu));  // 224.0.0.251 (mDNS)
    CHECK(!clew::is_v4_dns_interceptable(0xFFFFFFFFu));  // 255.255.255.255
    CHECK(clew::is_v4_dns_interceptable(0xC0A80101u));   // 192.168.1.1 (LAN router DNS)
    CHECK(clew::is_v4_dns_interceptable(0x0A000001u));   // 10.0.0.1
    CHECK(clew::is_v4_dns_interceptable(0x08080808u));   // 8.8.8.8

    const std::array<uint8_t, 16> v6_unspec{};
    const std::array<uint8_t, 16> v6_loop{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const std::array<uint8_t, 16> v6_mdns{0xff,0x02,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb};
    const std::array<uint8_t, 16> v6_ll{0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const std::array<uint8_t, 16> v6_ula{0xfd,0x00,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const std::array<uint8_t, 16> v6_pub{0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88};
    CHECK(!clew::is_v6_dns_interceptable(v6_unspec.data()));
    CHECK(!clew::is_v6_dns_interceptable(v6_loop.data()));
    CHECK(!clew::is_v6_dns_interceptable(v6_mdns.data()));
    CHECK(clew::is_v6_dns_interceptable(v6_ll.data()));
    CHECK(clew::is_v6_dns_interceptable(v6_ula.data()));
    CHECK(clew::is_v6_dns_interceptable(v6_pub.data()));

    std::cout << "PASS IPv4/IPv6 DNS interceptable checks\n";
}

#ifdef _WIN32
void test_rule_only_filter_tracker_and_config() {
    // Rule-only destination evaluators ignore global RFC1918 / local-scope but
    // keep explicit per-rule dst_filter exclusions.
    clew::TrafficFilter f;
    f.exclude_cidrs.push_back(clew::CidrRange::parse("192.168.99.0/24"));
    f.exclude_ports.push_back({853, 853});
    CHECK(clew::evaluate_destination_rule_only(&f, 0xC0A80101u, 53) == clew::IpExcludeReason::none);
    CHECK(clew::evaluate_destination_rule_only(&f, 0xC0A86301u, 53) == clew::IpExcludeReason::rule);
    CHECK(clew::evaluate_destination_rule_only(nullptr, 0xC0A80101u, 53) == clew::IpExcludeReason::none);

    clew::TrafficFilter port_only;
    port_only.include_ports.push_back({443, 443});
    CHECK(clew::evaluate_destination_rule_only(&port_only, 0x08080808u, 53)
          == clew::IpExcludeReason::include_port_miss);

    const std::array<uint8_t, 16> v6_ll{0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const std::array<uint8_t, 16> v6_ula{0xfd,0x00,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    clew::TrafficFilter v6f;
    v6f.exclude_cidrs.push_back(clew::CidrRange::parse("fd00::/64"));
    CHECK(clew::evaluate_destination_v6_rule_only(&v6f, v6_ll.data(), 53) == clew::IpExcludeReason::none);
    CHECK(clew::evaluate_destination_v6_rule_only(&v6f, v6_ula.data(), 53)
          == clew::IpExcludeReason::rule);

    // PolicyTable / PolicyReader rule-only evaluation.
    clew::PolicyPublisher pub;
    auto table = std::make_shared<clew::PolicyTable>();
    table->rows.resize(2);
    table->rows[0].global_cidrs.push_back(clew::CidrRange::parse("192.168.0.0/16"));
    table->rows[1].global_cidrs = table->rows[0].global_cidrs;
    table->rows[1].rule = f;
    pub.publish(table);
    clew::PolicyReader reader(pub);
    CHECK(reader.evaluate(1, 0xC0A80101u, 53) == clew::IpExcludeReason::global);
    CHECK(reader.evaluate_rule_only(1, 0xC0A80101u, 53) == clew::IpExcludeReason::none);
    CHECK(reader.evaluate_rule_only(1, 0xC0A86301u, 53) == clew::IpExcludeReason::rule);

    // UdpPortTracker dns_only state: invisible to is_active()/get(), visible to get_any_proxied().
    auto tracker = std::make_unique<clew::UdpPortTracker>();
    clew::UdpTrackerEntry te{2, 4242, 1};
    tracker->put_dns_only(clew::udp_family::v4, 54321, te);
    CHECK(tracker->decided(clew::udp_family::v4, 54321));
    CHECK(!tracker->is_active(clew::udp_family::v4, 54321));
    CHECK(!tracker->is_active(54321));
    CHECK(!tracker->get(clew::udp_family::v4, 54321).has_value());
    auto any = tracker->get_any_proxied(clew::udp_family::v4, 54321);
    CHECK(any.has_value() && any->dns_only && any->entry.group_id == 2 && any->entry.pid == 4242);
    // Dual-stack fallback from v6 dns_only slot works for v4 datagrams too.
    tracker->put_dns_only(clew::udp_family::v6, 54322, te);
    auto dual = tracker->get_any_proxied(clew::udp_family::v4, 54322);
    CHECK(dual.has_value() && dual->dns_only && !dual->system_dns && dual->entry.group_id == 2);
    tracker->clear(clew::udp_family::v6, 54322, 4242);
    CHECK(!tracker->get_any_proxied(clew::udp_family::v4, 54322).has_value());

    // UdpPortTracker system_dns state: invisible to is_active()/get(), visible
    // to get_any_proxied() with both dns_only=true and system_dns=true.
    clew::UdpTrackerEntry sys_te{0, 8888, 0};
    tracker->put_system_dns(clew::udp_family::v4, 54323, sys_te);
    CHECK(tracker->decided(clew::udp_family::v4, 54323));
    CHECK(!tracker->is_active(clew::udp_family::v4, 54323));
    CHECK(!tracker->get(clew::udp_family::v4, 54323).has_value());
    auto sys_slot = tracker->get_any_proxied(clew::udp_family::v4, 54323);
    CHECK(sys_slot.has_value() && sys_slot->dns_only && sys_slot->system_dns &&
          sys_slot->entry.group_id == 0 && sys_slot->entry.pid == 8888);
    tracker->clear(clew::udp_family::v4, 54323, 8888);
    CHECK(!tracker->get_any_proxied(clew::udp_family::v4, 54323).has_value());

    // DnsConfig JSON roundtrip + missing bypass_suffixes backward compatibility.
    const nlohmann::json legacy = {{"enabled", false}, {"upstream_host", "1.1.1.1"}};
    const auto parsed_legacy = legacy.get<clew::DnsConfig>();
    CHECK(parsed_legacy.mode == "transparent");
    CHECK(parsed_legacy.upstream_host == "1.1.1.1");
    CHECK(parsed_legacy.bypass_suffixes.empty());

    clew::DnsConfig cfg;
    CHECK(cfg.mode == "transparent");
    cfg.bypass_suffixes = {"corp.internal", "home.test"};
    const nlohmann::json j = cfg;
    const auto parsed = j.get<clew::DnsConfig>();
    CHECK(parsed.bypass_suffixes.size() == 2);
    CHECK(parsed.bypass_suffixes[0] == "corp.internal");
    CHECK(parsed.bypass_suffixes[1] == "home.test");

    std::cout << "PASS rule-only policy table, UdpPortTracker dns_only/system_dns, and DnsConfig JSON\n";
}
#endif

} // namespace

int main() {
    try {
        test_dns_wire_extensions();
        test_dns_policy();
        test_dns_cache();
        test_dns_interceptable();
#ifdef _WIN32
        test_rule_only_filter_tracker_and_config();
#endif
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << '\n';
        return 1;
    }
}
