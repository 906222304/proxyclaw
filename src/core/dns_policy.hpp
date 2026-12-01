#pragma once

// DnsPolicy: decides whether a queried domain should bypass the proxy DNS
// upstream and resolve directly through the local OS/router DNS.
//
// Built-in LAN/local suffixes always bypass so local hostnames, mDNS, home
// routers, corporate reverse-DNS lookups, and RFC 8375 names never break.
// User-configured `dns.bypass_suffixes` (e.g. ".corp.example", "*.cn") are
// published via immutable snapshot swap so hot-path readers take only a
// shared_ptr copy under a brief lock.
//
// Header-only and portable (unit-tested off Windows too).

#include <array>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace clew {

class DnsPolicy {
public:
    static constexpr std::array<std::string_view, 7> kBuiltinBypassSuffixes = {
        "local",
        "lan",
        "home.arpa",
        "internal",
        "localdomain",
        "in-addr.arpa",
        "ip6.arpa",
    };

    DnsPolicy()
        : custom_(std::make_shared<const std::vector<std::string>>())
        , exact_hosts_(std::make_shared<const std::vector<std::string>>()) {}

    // Normalize a user-provided suffix rule (e.g. "  *.Corp.Example. " -> "corp.example").
    // Returns empty string when the entry is blank or contains only wildcards/dots.
    [[nodiscard]] static std::string normalize_suffix(std::string_view raw) {
        auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!raw.empty() && is_ws(raw.front())) raw.remove_prefix(1);
        while (!raw.empty() && is_ws(raw.back())) raw.remove_suffix(1);
        while (!raw.empty() && (raw.front() == '*' || raw.front() == '.')) raw.remove_prefix(1);
        while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1);
        if (raw.empty()) return {};

        std::string out;
        out.reserve(raw.size());
        for (char c : raw) {
            if (is_ws(c)) return {};  // whitespace inside domain is invalid
            out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c));
        }
        return out;
    }

    // Normalize a queried domain name to lowercase without trailing dots.
    [[nodiscard]] static std::string normalize_domain(std::string_view qname) {
        while (!qname.empty() && qname.back() == '.') qname.remove_suffix(1);
        std::string out;
        out.reserve(qname.size());
        for (char c : qname) {
            out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c));
        }
        return out;
    }

    // Exact or label-boundary suffix match ("corp.test" matches "corp.test" and
    // "git.corp.test", never "notcorp.test"). Both inputs must be normalized.
    [[nodiscard]] static bool matches_suffix(std::string_view domain,
                                             std::string_view suffix) noexcept {
        if (suffix.empty() || domain.size() < suffix.size()) return false;
        if (!domain.ends_with(suffix)) return false;
        return domain.size() == suffix.size() ||
               domain[domain.size() - suffix.size() - 1] == '.';
    }

    void set_bypass_suffixes(const std::vector<std::string>& raw_suffixes) {
        auto next = std::make_shared<std::vector<std::string>>();
        next->reserve(raw_suffixes.size());
        for (const auto& s : raw_suffixes) {
            auto norm = normalize_suffix(s);
            if (!norm.empty()) next->push_back(std::move(norm));
        }
        std::scoped_lock lk(mu_);
        custom_ = std::move(next);
    }

    // Exact-match hostnames that must always resolve via local OS DNS (e.g.,
    // configured SOCKS5 proxy domain names, avoiding bootstrap loops under
    // transparent system Dnscache interception).
    void set_bypass_hosts(const std::vector<std::string>& raw_hosts) {
        auto next = std::make_shared<std::vector<std::string>>();
        next->reserve(raw_hosts.size());
        for (const auto& h : raw_hosts) {
            auto norm = normalize_suffix(h);
            if (!norm.empty() && norm.find('.') != std::string::npos) {
                next->push_back(std::move(norm));
            }
        }
        std::scoped_lock lk(mu_);
        exact_hosts_ = std::move(next);
    }

    [[nodiscard]] std::vector<std::string> bypass_suffixes() const {
        auto snap = load_custom();
        return *snap;
    }

    [[nodiscard]] bool is_bypassed(std::string_view qname) const {
        const std::string dom = normalize_domain(qname);
        // Root / empty or single-label hostnames (e.g. "localhost", "router",
        // "nas") are local LAN names and always resolve directly.
        if (dom.empty() || dom.find('.') == std::string::npos) return true;

        for (std::string_view suf : kBuiltinBypassSuffixes) {
            if (matches_suffix(dom, suf)) return true;
        }
        std::shared_ptr<const std::vector<std::string>> custom;
        std::shared_ptr<const std::vector<std::string>> hosts;
        {
            std::scoped_lock lk(mu_);
            custom = custom_;
            hosts = exact_hosts_;
        }
        for (const auto& suf : *custom) {
            if (matches_suffix(dom, suf)) return true;
        }
        for (const auto& host : *hosts) {
            if (dom == host) return true;
        }
        return false;
    }

private:
    [[nodiscard]] std::shared_ptr<const std::vector<std::string>> load_custom() const {
        std::scoped_lock lk(mu_);
        return custom_;
    }

    mutable std::mutex mu_;
    std::shared_ptr<const std::vector<std::string>> custom_;
    std::shared_ptr<const std::vector<std::string>> exact_hosts_;
};

} // namespace clew
