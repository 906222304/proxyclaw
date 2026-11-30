#pragma once

// DnsCache: thread-safe bounded LRU + TTL cache for DNS wire responses.
//
// Keyed by (group_id, lowercased qname, qtype, qclass) so different proxy
// groups never cross-contaminate region-specific CDN answers. Stamped with
// the caller's transaction ID on every hit; expired entries are evicted lazily
// on lookup.
//
// Header-only and portable (unit-tested off Windows too).

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "core/dns_wire.hpp"

namespace clew {

struct DnsCacheKey {
    uint32_t group_id{0};
    std::string qname;     // lowercased dotted domain (no trailing dot)
    uint16_t qtype{0};
    uint16_t qclass{dns_wire::kClassIN};

    bool operator==(const DnsCacheKey&) const = default;
};

struct DnsCacheKeyHash {
    size_t operator()(const DnsCacheKey& k) const noexcept {
        size_t h = std::hash<std::string>{}(k.qname);
        auto mix = [&](size_t v) {
            h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
        };
        mix(static_cast<size_t>(k.group_id));
        mix(static_cast<size_t>(k.qtype));
        mix(static_cast<size_t>(k.qclass));
        return h;
    }
};

struct DnsCacheStats {
    size_t   entries{0};
    size_t   capacity{0};
    size_t   peak{0};
    uint64_t hits{0};
    uint64_t misses{0};
    uint64_t evictions{0};
};

class DnsCache {
public:
    using clock = std::chrono::steady_clock;

    explicit DnsCache(size_t capacity = 4096, uint32_t max_ttl_sec = 300)
        : capacity_(capacity == 0 ? 1 : capacity)
        , max_ttl_sec_(max_ttl_sec == 0 ? 1 : max_ttl_sec) {}

    // Lookup a cached wire response and stamp `client_id` into bytes [0..1].
    [[nodiscard]] std::optional<std::vector<uint8_t>> lookup(
        const DnsCacheKey& key, uint16_t client_id,
        clock::time_point now = clock::now()) {
        std::scoped_lock lk(mu_);
        auto it = index_.find(key);
        if (it == index_.end()) {
            ++misses_;
            return std::nullopt;
        }
        auto node = it->second;
        if (node->expires_at <= now) {
            index_.erase(it);
            lru_.erase(node);
            ++misses_;
            return std::nullopt;
        }
        lru_.splice(lru_.begin(), lru_, node);
        ++hits_;
        std::vector<uint8_t> reply = node->wire;
        if (reply.size() >= 2) {
            dns_wire::set_id(reply, client_id);
        }
        return reply;
    }

    // Insert or refresh a wire response for `ttl_sec` seconds (clamped to max_ttl_sec_).
    // Ignores ttl_sec == 0 or malformed packets (< 12 bytes).
    void put(DnsCacheKey key, std::vector<uint8_t> wire, uint32_t ttl_sec,
             clock::time_point now = clock::now()) {
        if (ttl_sec == 0 || wire.size() < 12) return;
        const uint32_t clamped = (std::min)(ttl_sec, max_ttl_sec_);
        const auto expires_at = now + std::chrono::seconds(clamped);

        std::scoped_lock lk(mu_);
        if (auto it = index_.find(key); it != index_.end()) {
            auto node = it->second;
            node->wire = std::move(wire);
            node->expires_at = expires_at;
            lru_.splice(lru_.begin(), lru_, node);
            return;
        }
        if (lru_.size() >= capacity_) {
            const auto& victim = lru_.back();
            index_.erase(victim.key);
            lru_.pop_back();
            ++evictions_;
        }
        lru_.push_front(Entry{std::move(key), std::move(wire), expires_at});
        index_.emplace(lru_.front().key, lru_.begin());
        if (lru_.size() > peak_) peak_ = lru_.size();
    }

    void clear() {
        std::scoped_lock lk(mu_);
        index_.clear();
        lru_.clear();
    }

    [[nodiscard]] DnsCacheStats stats() const {
        std::scoped_lock lk(mu_);
        return {
            .entries   = lru_.size(),
            .capacity  = capacity_,
            .peak      = peak_,
            .hits      = hits_,
            .misses    = misses_,
            .evictions = evictions_,
        };
    }

private:
    struct Entry {
        DnsCacheKey key;
        std::vector<uint8_t> wire;
        clock::time_point expires_at;
    };

    size_t capacity_;
    uint32_t max_ttl_sec_;

    mutable std::mutex mu_;
    std::list<Entry> lru_;
    std::unordered_map<DnsCacheKey, std::list<Entry>::iterator, DnsCacheKeyHash> index_;
    size_t peak_{0};
    uint64_t hits_{0};
    uint64_t misses_{0};
    uint64_t evictions_{0};
};

} // namespace clew
