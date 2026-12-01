#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace clew::dns_wire {
inline constexpr uint16_t kTypeA     = 1;
inline constexpr uint16_t kTypeSOA   = 6;
inline constexpr uint16_t kTypeAAAA  = 28;
inline constexpr uint16_t kTypeOPT   = 41;
inline constexpr uint16_t kClassIN   = 1;

inline uint16_t u16(const uint8_t* p) { return uint16_t(uint16_t(p[0]) << 8 | p[1]); }
inline uint32_t u32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
inline void set_id(std::vector<uint8_t>& p, uint16_t id) {
    p[0] = static_cast<uint8_t>(id >> 8);
    p[1] = static_cast<uint8_t>(id);
}
// Follow compression pointers with bounded hops, retaining the next field position.
inline bool name(std::span<const uint8_t> p, size_t& pos, std::string& key) {
    size_t cursor = pos, length = 0;
    bool jumped = false;
    for (size_t hops = 0; hops < 128; ++hops) {
        if (cursor >= p.size())
            return false;
        uint8_t n = p[cursor++];
        if ((n & 0xc0) == 0xc0) {
            if (cursor >= p.size())
                return false;
            size_t target = size_t(n & 0x3f) << 8 | p[cursor++];
            if (!jumped)
                pos = cursor;
            jumped = true;
            cursor = target;
            continue;
        }
        if (n > 63 || cursor + n > p.size())
            return false;
        length += size_t(n) + 1;
        if (length > 255)
            return false;
        key.push_back(static_cast<char>(n));
        for (size_t i = 0; i < n; ++i) {
            auto c = p[cursor++];
            key.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c));
        }
        if (!jumped)
            pos = cursor;
        if (!n)
            return true;
    }
    return false;
}
// Decode a DNS name to lowercased dotted text (no trailing dot; root -> "").
inline bool dotted_name(std::span<const uint8_t> p, size_t& pos, std::string& out) {
    size_t cursor = pos, length = 0;
    bool jumped = false;
    out.clear();
    for (size_t hops = 0; hops < 128; ++hops) {
        if (cursor >= p.size())
            return false;
        uint8_t n = p[cursor++];
        if ((n & 0xc0) == 0xc0) {
            if (cursor >= p.size())
                return false;
            size_t target = size_t(n & 0x3f) << 8 | p[cursor++];
            if (!jumped)
                pos = cursor;
            jumped = true;
            cursor = target;
            continue;
        }
        if (n > 63 || cursor + n > p.size())
            return false;
        length += size_t(n) + 1;
        if (length > 255)
            return false;
        if (n > 0) {
            if (!out.empty())
                out.push_back('.');
            for (size_t i = 0; i < n; ++i) {
                auto c = p[cursor++];
                out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c));
            }
        }
        if (!jumped)
            pos = cursor;
        if (!n)
            return true;
    }
    return false;
}
struct questions {
    std::string key;
    size_t end = 12;
};
inline std::optional<questions> parse_questions(std::span<const uint8_t> p) {
    if (p.size() < 12)
        return std::nullopt;
    auto count = u16(p.data() + 4);
    if (!count || count > 16)
        return std::nullopt;
    questions q;
    for (uint16_t i = 0; i < count; ++i) {
        if (!name(p, q.end, q.key) || q.end + 4 > p.size())
            return std::nullopt;
        q.key.append(reinterpret_cast<const char*>(p.data() + q.end), 4);
        q.end += 4;
    }
    return q;
}
struct question_info {
    std::string qname;     // lowercased dotted name without trailing dot
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    uint16_t qdcount = 0;
    size_t end = 12;       // byte offset right after the entire Question section
};
inline std::optional<question_info> parse_first_question(std::span<const uint8_t> p) {
    if (p.size() < 12)
        return std::nullopt;
    const uint16_t count = u16(p.data() + 4);
    if (!count || count > 16)
        return std::nullopt;
    question_info info;
    info.qdcount = count;
    size_t pos = 12;
    if (!dotted_name(p, pos, info.qname) || pos + 4 > p.size())
        return std::nullopt;
    info.qtype = u16(p.data() + pos);
    info.qclass = u16(p.data() + pos + 2);
    pos += 4;
    for (uint16_t i = 1; i < count; ++i) {
        std::string ignored;
        if (!name(p, pos, ignored) || pos + 4 > p.size())
            return std::nullopt;
        pos += 4;
    }
    info.end = pos;
    return info;
}
inline bool matches(std::span<const uint8_t> r, std::span<const uint8_t> q) {
    if (r.size() < 12 || q.size() < 12 || !(r[2] & 0x80) || u16(r.data()) != u16(q.data()) ||
        (r[2] & 0x78) != (q[2] & 0x78) || u16(r.data() + 4) != u16(q.data() + 4))
        return false;
    auto rq = parse_questions(r), qq = parse_questions(q);
    return rq && qq && rq->key == qq->key;
}
// Keep opcode, RD, CD and questions; discard other sections.
inline std::vector<uint8_t> empty_response(std::span<const uint8_t> q, uint8_t rcode,
                                           bool tc = false) {
    auto info = parse_questions(q);
    if (!info)
        return {};
    std::vector<uint8_t> r(q.begin(), q.begin() + info->end);
    r[2] = static_cast<uint8_t>((q[2] & 0x79) | 0x80 | (tc ? 2 : 0));
    r[3] = static_cast<uint8_t>((q[3] & 0x10) | 0x80 | rcode);
    for (size_t i = 6; i < 12; ++i)
        r[i] = 0;
    return r;
}
// Respect the client's EDNS UDP size when returning an upstream TCP answer.
inline size_t udp_limit(std::span<const uint8_t> q) {
    auto info = parse_questions(q);
    if (!info)
        return 512;
    size_t pos = info->end;
    uint32_t before_opt = uint32_t(u16(q.data() + 6)) + u16(q.data() + 8);
    uint32_t count = before_opt + u16(q.data() + 10);
    for (uint32_t i = 0; i < count; ++i) {
        std::string ignored;
        if (!name(q, pos, ignored) || pos + 10 > q.size())
            break;
        auto type = u16(q.data() + pos), cls = u16(q.data() + pos + 2),
             len = u16(q.data() + pos + 8);
        pos += 10;
        if (pos + len > q.size())
            break;
        if (i >= before_opt && type == kTypeOPT)
            return cls < 512 ? 512 : (cls > 65507 ? 65507 : cls);
        pos += len;
    }
    return 512;
}
// Build a standard recursive DNS query (RD=1, IN class). Empty on invalid name.
inline std::vector<uint8_t> build_query(std::string_view qname, uint16_t qtype, uint16_t id = 0) {
    if (!qname.empty() && qname.back() == '.')
        qname.remove_suffix(1);
    if (qname.empty() || qname.size() > 253)
        return {};
    std::vector<uint8_t> pkt(12, 0);
    pkt[0] = static_cast<uint8_t>(id >> 8);
    pkt[1] = static_cast<uint8_t>(id);
    pkt[2] = 0x01; // RD=1
    pkt[5] = 0x01; // QDCOUNT=1
    if (!qname.empty()) {
        size_t pos = 0;
        while (pos < qname.size()) {
            const size_t dot = qname.find('.', pos);
            const size_t end = dot == std::string_view::npos ? qname.size() : dot;
            const size_t len = end - pos;
            if (len == 0 || len > 63)
                return {};
            pkt.push_back(static_cast<uint8_t>(len));
            for (size_t i = pos; i < end; ++i)
                pkt.push_back(static_cast<uint8_t>(qname[i]));
            if (dot == std::string_view::npos)
                break;
            pos = dot + 1;
        }
    }
    pkt.push_back(0); // root label
    pkt.push_back(static_cast<uint8_t>(qtype >> 8));
    pkt.push_back(static_cast<uint8_t>(qtype));
    pkt.push_back(static_cast<uint8_t>(kClassIN >> 8));
    pkt.push_back(static_cast<uint8_t>(kClassIN));
    return pkt;
}
// Cacheable TTL (seconds) for a DNS wire response. Returns 0 when the response
// must not be cached (truncated, malformed, SERVFAIL/REFUSED, or explicit TTL 0).
inline uint32_t extract_cache_ttl(std::span<const uint8_t> r, uint32_t min_cap = 5,
                                  uint32_t max_cap = 300, uint32_t neg_max_cap = 60) {
    if (r.size() < 12 || !(r[2] & 0x80) || (r[2] & 0x02))
        return 0;
    const uint8_t rcode = r[3] & 0x0F;
    if (rcode != 0 && rcode != 3)
        return 0;
    const auto q = parse_questions(r);
    if (!q)
        return 0;

    const uint16_t ancount = u16(r.data() + 6);
    const uint16_t nscount = u16(r.data() + 8);
    size_t pos = q->end;

    if (rcode == 0 && ancount > 0) {
        uint32_t min_ttl = (std::numeric_limits<uint32_t>::max)();
        bool saw_rr = false;
        for (uint16_t i = 0; i < ancount; ++i) {
            std::string ignored;
            if (!name(r, pos, ignored) || pos + 10 > r.size())
                return 0;
            const uint16_t type = u16(r.data() + pos);
            const uint32_t ttl = u32(r.data() + pos + 4);
            const uint16_t rdlen = u16(r.data() + pos + 8);
            pos += 10;
            if (pos + rdlen > r.size())
                return 0;
            if (type != kTypeOPT) {
                saw_rr = true;
                min_ttl = (std::min)(min_ttl, ttl);
            }
            pos += rdlen;
        }
        if (!saw_rr || min_ttl == 0)
            return 0;
        return std::clamp(min_ttl, min_cap, max_cap);
    }

    // Negative response (NXDOMAIN or NOERROR NODATA): skip any answers and
    // look for an SOA record in Authority (RFC 2308 section 5).
    for (uint16_t i = 0; i < ancount; ++i) {
        std::string ignored;
        if (!name(r, pos, ignored) || pos + 10 > r.size())
            return 0;
        const uint16_t rdlen = u16(r.data() + pos + 8);
        pos += 10;
        if (pos + rdlen > r.size())
            return 0;
        pos += rdlen;
    }
    for (uint16_t i = 0; i < nscount; ++i) {
        std::string ignored;
        if (!name(r, pos, ignored) || pos + 10 > r.size())
            return 0;
        const uint16_t type = u16(r.data() + pos);
        const uint32_t rr_ttl = u32(r.data() + pos + 4);
        const uint16_t rdlen = u16(r.data() + pos + 8);
        pos += 10;
        if (pos + rdlen > r.size())
            return 0;
        const size_t rdata_end = pos + rdlen;
        if (type == kTypeSOA) {
            size_t sp = pos;
            if (name(r, sp, ignored) && name(r, sp, ignored) && sp + 20 <= rdata_end) {
                const uint32_t soa_min = u32(r.data() + sp + 16);
                const uint32_t neg_ttl = (std::min)(rr_ttl, soa_min);
                if (neg_ttl == 0)
                    return 0;
                return std::clamp(neg_ttl, min_cap, neg_max_cap);
            }
        }
        pos = rdata_end;
    }
    return 0;
}
struct resolved_ips {
    uint8_t rcode = 0;
    std::vector<uint32_t> ipv4_host;
    std::vector<std::array<uint8_t, 16>> ipv6;
    uint32_t ttl_sec = 0;
};
// Parse A and AAAA answer records from a DNS wire response.
inline std::optional<resolved_ips> extract_ips(std::span<const uint8_t> r) {
    if (r.size() < 12 || !(r[2] & 0x80) || (r[2] & 0x02))
        return std::nullopt;
    const auto q = parse_questions(r);
    if (!q)
        return std::nullopt;

    resolved_ips out;
    out.rcode = r[3] & 0x0F;
    out.ttl_sec = extract_cache_ttl(r);
    const uint16_t ancount = u16(r.data() + 6);
    size_t pos = q->end;
    for (uint16_t i = 0; i < ancount; ++i) {
        std::string ignored;
        if (!name(r, pos, ignored) || pos + 10 > r.size())
            return std::nullopt;
        const uint16_t type = u16(r.data() + pos);
        const uint16_t cls = u16(r.data() + pos + 2);
        const uint16_t rdlen = u16(r.data() + pos + 8);
        pos += 10;
        if (pos + rdlen > r.size())
            return std::nullopt;
        if (cls == kClassIN && type == kTypeA && rdlen == 4) {
            out.ipv4_host.push_back(u32(r.data() + pos));
        } else if (cls == kClassIN && type == kTypeAAAA && rdlen == 16) {
            std::array<uint8_t, 16> addr{};
            std::copy_n(r.data() + pos, 16, addr.begin());
            out.ipv6.push_back(addr);
        }
        pos += rdlen;
    }
    return out;
}
} // namespace clew::dns_wire
