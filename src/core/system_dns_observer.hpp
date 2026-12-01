#pragma once

// Observer interface notified by WinDivert transparent system DNS (Dnscache)
// interception so DnsManager can track cache_hits / proxied / bypassed /
// fallback counts and push live fallback state transitions to the UI.

namespace clew {

struct SystemDnsObserver {
    virtual ~SystemDnsObserver() = default;
    virtual void on_system_dns_cache_hit() = 0;
    virtual void on_system_dns_proxied() = 0;
    virtual void on_system_dns_bypassed() = 0;
    virtual void on_system_dns_fallback() = 0;
};

} // namespace clew
