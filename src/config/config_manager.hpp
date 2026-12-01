#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <format>
#include <thread>
#include <vector>
#include <fstream>
#include <filesystem>
#include <nlohmann/json.hpp>
#include "core/log.hpp"

#include "config/types.hpp"

namespace clew {

class config_manager {
private:
    static std::string path_utf8(const std::filesystem::path& p) {
        const auto u8 = p.u8string();
        return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
    }

    ConfigV2 v2_config_;
    std::filesystem::path config_path_;
    std::string last_raw_;
    bool has_v2_ = false;

public:
    explicit config_manager(const std::filesystem::path& path = "proxyclaw.json")
        : config_path_(path) {}

    bool load() {
        auto source_path = config_path_;
        if (!std::filesystem::exists(source_path) &&
            config_path_.filename() == "proxyclaw.json") {
            const auto legacy_path = config_path_.parent_path() / "clew.json";
            if (std::filesystem::exists(legacy_path)) source_path = legacy_path;
        }
        if (!std::filesystem::exists(source_path)) {
            PC_LOG_INFO("Config file not found, using defaults");
            v2_config_ = ConfigV2{};
            has_v2_ = true;
            // ConfigV2{} default-constructs proxy_groups as empty; without
            // this call the on-disk file would also be persisted with an
            // empty proxy_groups array, leaving id=0 ("default") absent
            // until the next launch (which would re-load and run
            // ensure_proxy_groups()). Was harmless when cwd was the
            // project root (config always existed there), but became
            // visible once main.cpp pinned cwd to the exe directory.
            ensure_proxy_groups();
            return save();
        }

        try {
            std::ifstream file(source_path);
            nlohmann::json j;
            file >> j;
            last_raw_ = j.dump(2);

            v2_config_ = j.get<ConfigV2>();
            has_v2_ = true;

            normalize_dns_config();
            ensure_proxy_groups();

            PC_LOG_INFO("Config loaded from {}", path_utf8(source_path));
            if (source_path != config_path_) {
                // Keep the original file intact so the upstream build can
                // still use it. All subsequent writes go to the new name.
                PC_LOG_INFO("Importing legacy Clew config into {}", path_utf8(config_path_));
                return save();
            }
            return true;
        } catch (const std::exception& e) {
            PC_LOG_ERROR("Failed to load config: {}", e.what());
            return false;
        }
    }

    bool save() {
        try {
            // 1. Serialize first. If nlohmann::json throws (non-UTF8 value,
            //    etc.) we bail out before touching the filesystem, so the
            //    existing file is never truncated.
            nlohmann::json j = v2_config_;
            std::string content = j.dump(2);

            // 2. Write to a temp file then rename atomically. This avoids
            //    leaving a half-written config on disk if the process
            //    crashes mid-write.
            //    The temp name is unique per save so two writers can never
            //    interleave into (or rename away) the same temp file.
            auto tmp_path = config_path_;
            tmp_path += unique_tmp_suffix();
            {
                std::ofstream file(tmp_path, std::ios::binary | std::ios::trunc);
                if (!file) {
                    PC_LOG_ERROR("Failed to open {} for writing", path_utf8(tmp_path));
                    return false;
                }
                file.write(content.data(), static_cast<std::streamsize>(content.size()));
                file.flush();
                if (!file) {
                    PC_LOG_ERROR("Failed to write {}", path_utf8(tmp_path));
                    return false;
                }
            }

            std::error_code ec;
            std::filesystem::rename(tmp_path, config_path_, ec);
            if (ec) {
                PC_LOG_ERROR("Failed to rename {} -> {}: {}",
                             path_utf8(tmp_path), path_utf8(config_path_), ec.message());
                std::filesystem::remove(tmp_path, ec);
                return false;
            }

            last_raw_ = std::move(content);
            PC_LOG_INFO("Config saved to {}", path_utf8(config_path_));
            return true;
        } catch (const std::exception& e) {
            PC_LOG_ERROR("Failed to save config: {}", e.what());
            return false;
        }
    }

    ConfigV2& get_v2() { return v2_config_; }
    const ConfigV2& get_v2() const { return v2_config_; }

    std::string get_raw_config() const { return last_raw_; }

    // Set raw config (from JSON editor or config import). Applies versioned
    // migration (v1 -> v2) and proxy_groups normalization. Returns error
    // message or empty on success.
    std::string set_raw_config(const std::string& json_string) {
        try {
            nlohmann::json j = nlohmann::json::parse(json_string);
            if (!j.is_object()) {
                return "Validation error: config root must be a JSON object";
            }

            const int ver = j.value("version", 2);
            if (ver < 1 || ver > 2) {
                return std::format("Unsupported config version: {} (supported: 1-2)", ver);
            }
            if (ver == 1) {
                j["version"] = 2;
            }

            ConfigV2 test = j.get<ConfigV2>();
            test.version = 2;

            ConfigV2 previous = std::move(v2_config_);
            v2_config_ = std::move(test);
            has_v2_ = true;
            ensure_proxy_groups(/*persist=*/false);
            normalize_dns_config();
            normalize_group_counter();
            if (!save()) {
                v2_config_ = std::move(previous);
                return "Failed to save config file";
            }
            return "";
        } catch (const nlohmann::json::parse_error& e) {
            return std::string("JSON parse error: ") + e.what();
        } catch (const std::exception& e) {
            return std::string("Validation error: ") + e.what();
        }
    }

    bool reload() { return load(); }

    const ProxyGroup* get_group_by_id(uint32_t id) const {
        for (const auto& g : v2_config_.proxy_groups) {
            if (g.id == id) return &g;
        }
        return nullptr;
    }

    const std::vector<ProxyGroup>& get_proxy_groups() const {
        return v2_config_.proxy_groups;
    }

private:
    // ".<thread>.<seq>.tmp" — unique within the process; the single-instance
    // guard makes it unique across processes sharing a config file.
    static std::string unique_tmp_suffix() {
        static std::atomic<uint64_t> seq{0};
        const auto tid = std::hash<std::thread::id>{}(std::this_thread::get_id());
        return std::format(".{:x}.{}.tmp", tid, seq.fetch_add(1, std::memory_order_relaxed));
    }

    void normalize_dns_config() {
        if (v2_config_.dns.mode.empty() || v2_config_.dns.mode == "forwarder") {
            v2_config_.dns.mode = "transparent";
        }
    }

    void normalize_group_counter() {
        uint32_t max_id = 0;
        for (const auto& g : v2_config_.proxy_groups) {
            if (g.id > max_id) max_id = g.id;
        }
        if (v2_config_.next_group_id <= max_id) {
            v2_config_.next_group_id = max_id + 1;
        }
    }

    // Ensure proxy_groups is populated (migration from default_proxy / inline proxy)
    void ensure_proxy_groups(bool persist = true) {
        if (!v2_config_.proxy_groups.empty()) {
            normalize_group_counter();
            return;
        }

        ProxyGroup default_group;
        default_group.id = 0;
        default_group.name = "default";
        default_group.host = v2_config_.default_proxy.host;
        default_group.port = v2_config_.default_proxy.port;
        default_group.type = v2_config_.default_proxy.type;
        default_group.user = v2_config_.default_proxy.user;
        default_group.password = v2_config_.default_proxy.password;
        v2_config_.proxy_groups.push_back(default_group);

        for (auto& rule : v2_config_.auto_rules) {
            if (rule.proxy.host.empty()) {
                rule.proxy_group_id = 0;
                continue;
            }

            bool found = false;
            for (const auto& g : v2_config_.proxy_groups) {
                if (g.host == rule.proxy.host && g.port == rule.proxy.port &&
                    g.type == rule.proxy.type && g.user == rule.proxy.user &&
                    g.password == rule.proxy.password) {
                    rule.proxy_group_id = g.id;
                    found = true;
                    break;
                }
            }

            if (!found) {
                ProxyGroup new_group;
                new_group.id = v2_config_.next_group_id++;
                new_group.name = std::format("group_{}", new_group.id);
                new_group.host = rule.proxy.host;
                new_group.port = rule.proxy.port;
                new_group.type = rule.proxy.type;
                new_group.user = rule.proxy.user;
                new_group.password = rule.proxy.password;
                rule.proxy_group_id = new_group.id;
                v2_config_.proxy_groups.push_back(new_group);
            }
        }

        normalize_group_counter();
        PC_LOG_INFO("Migrated proxy config: {} groups created", v2_config_.proxy_groups.size());
        if (persist) save();
    }
};

} // namespace clew
