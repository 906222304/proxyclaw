#include "transport/route_registry.hpp"

#include <chrono>
#include <string>
#include <string_view>
#include <utility>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "common/api_context.hpp"
#include "common/api_exception.hpp"
#include "core/log.hpp"
#include "core/utf8_utils.hpp"

namespace clew {

namespace {

bool is_high_freq_poll_path(std::string_view path) noexcept {
    return path == "/api/logs" ||
           path == "/api/stats" ||
           path == "/api/icon" ||
           path == "/api/connections" ||
           path == "/api/tcp" ||
           path == "/api/udp" ||
           path == "/api/processes";
}

// DESIGN appendix: mandatory three-tier dispatch in every handler.
//
// Fast 2xx read-only polling GETs log at DEBUG to keep proxyclaw.log high-signal;
// mutations, slow requests (>= 50ms), non-2xx responses, and non-polling GETs log
// at INFO. Any error path (known api_exception, unexpected std::exception,
// unknown throw) is logged at WARN/ERROR with UTF-8 sanitization so the last
// seen route + failure mode is always in proxyclaw.log safely.
void dispatch(route_handler_fn handler,
              const httplib::Request& req,
              httplib::Response& res,
              const api_context& ctx) {
    const auto t0 = std::chrono::steady_clock::now();

    auto elapsed_us = [&]() {
        return std::chrono::duration_cast<std::chrono::microseconds>(
                   std::chrono::steady_clock::now() - t0).count();
    };

    try {
        handler(req, res, ctx);
        const int status = (res.status == -1) ? 200 : res.status;
        const auto dur_us = elapsed_us();
        if (req.method == "GET" &&
            status >= 200 && status < 300 &&
            dur_us < 50'000 &&
            is_high_freq_poll_path(req.path)) {
            PC_LOG_DEBUG("[api] {} {} -> {} ({}us)",
                         req.method, req.path, status, dur_us);
        } else {
            PC_LOG_INFO("[api] {} {} -> {} ({}us)",
                        req.method, req.path, status, dur_us);
        }
    } catch (const api_exception& e) {
        res.status = api_error_to_http_status(e.code());
        const std::string err_utf8 = ensure_utf8(e.message());
        nlohmann::json body;
        body["error"] = err_utf8;
        if (!e.details().is_null() && !e.details().empty()) {
            body["details"] = e.details();
        }
        res.set_content(
            body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
            "application/json");
        PC_LOG_WARN("[api] {} {} -> {} api_exception: {} ({}us)",
                    req.method, req.path, res.status, err_utf8, elapsed_us());
    } catch (const std::exception& e) {
        res.status = 500;
        res.set_content(R"({"error":"internal error"})", "application/json");
        PC_LOG_ERROR("[api] {} {} -> 500 std::exception: {} ({}us)",
                     req.method, req.path, ensure_utf8(e.what()), elapsed_us());
    } catch (...) {
        res.status = 500;
        res.set_content(R"({"error":"internal error"})", "application/json");
        PC_LOG_ERROR("[api] {} {} -> 500 non-std exception ({}us)",
                     req.method, req.path, elapsed_us());
    }
}

} // namespace

route_registry::route_registry(httplib::Server& server, api_context& ctx)
    : server_(server), ctx_(ctx) {}

void route_registry::add(const route_def& def) {
    std::string pattern{def.pattern};
    route_handler_fn handler = def.handler;

    // Capture a reference to the external api_context (owned by main.cpp)
    // instead of capturing `this`. route_registry is usually a short-lived
    // stack object in the server's constructor, so capturing its `this`
    // would leave the adapter lambda dangling for the rest of the server's
    // lifetime.
    const api_context& ctx_ref = ctx_;

    auto adapter = [handler, &ctx_ref](const httplib::Request& req, httplib::Response& res) {
        dispatch(handler, req, res, ctx_ref);
    };

    switch (def.method) {
        case http_method::get:     server_.Get(pattern,    adapter); break;
        case http_method::post:    server_.Post(pattern,   adapter); break;
        case http_method::put:     server_.Put(pattern,    adapter); break;
        case http_method::delete_: server_.Delete(pattern, adapter); break;
    }
}

} // namespace clew
