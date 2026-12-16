// Actual shell service and file reader, confined to this test executable's dir.
#include "core/utf8_utils.hpp"
#include "core/log.hpp"
#include "core/log_tail.hpp"
#include "core/exe_paths.hpp"
#include "services/shell_service.hpp"
#include <iostream>
#include <system_error>

static void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
static void write(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
    require(bool(output), "fixture write failed");
}
int main() {
    try {
        auto log = clew::exe_relative("proxyclaw.log");
        std::filesystem::remove(log);
        require(!clew::shell_service::read_log()["exists"].get<bool>(), "missing file failed");
        write(log, "");
        auto empty = clew::read_log_tail(log);
        require(empty.exists && empty.text.empty() && !empty.truncated, "empty file failed");
        write(log, "first\r\nsecond\r\nthird\r\n");
        auto tail = clew::read_log_tail(log, 256, 2);
        require(tail.text == "second\r\nthird\r\n" && tail.truncated, "line limit failed");
        write(log, "first\nsecond\nthird");
        require(clew::read_log_tail(log, 256, 2).text == "second\nthird", "partial final line failed");
        auto folder = clew::exe_directory() / L"log-tail-中文测试";
        std::filesystem::create_directories(folder);
        auto unicode = folder / L"日志.txt";
        write(unicode, "连接正常\n断线记录\n");
        require(clew::read_log_tail(unicode).text == "连接正常\n断线记录\n", "Unicode path/text failed");
        write(log, std::string(300'000, 'x'));
        auto huge = clew::read_log_tail(log);
        require(huge.text.size() == 256 * 1024 && huge.truncated, "byte bound/long line failed");
        std::string many;
        for (int i = 0; i < 1100; ++i) many += std::to_string(i) + "\n";
        write(log, many);
        auto snapshot = clew::shell_service::read_log();
        auto text = snapshot["text"].get<std::string>();
        require(text.starts_with("100\n") && text.ends_with("1099\n"), "fixed service line bound failed");
        require(snapshot["path"].get<std::string>() == log.string(), "service read outside own directory");
        write(log, "partial UTF-8: \xe4\xb8");
        auto encoded = clew::shell_service::read_log().dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
        require(nlohmann::json::parse(encoded)["text"].get<std::string>().starts_with("partial UTF-8:"), "partial UTF-8 serialization failed");
        auto rotated = clew::exe_relative("proxyclaw.previous.log");
        std::filesystem::remove(rotated);
        std::filesystem::rename(log, rotated);
        write(log, "new after rotation\n");
        require(clew::shell_service::read_log()["text"] == "new after rotation\n", "rotation selected stale file");

        // Phase 1 UTF-8 validation and normalization tests
        require(clew::is_valid_utf8(""), "empty UTF-8 check failed");
        require(clew::is_valid_utf8("ASCII 123"), "ASCII UTF-8 check failed");
        require(clew::is_valid_utf8("Antigravity.exe 的规则 → OK"), "multibyte UTF-8 check failed");
        require(clew::is_valid_utf8("\xF0\x9F\xA6\x80"), "4-byte UTF-8 check failed");
        require(clew::is_valid_utf8("\xED\x9F\xBF"), "U+D7FF UTF-8 check failed");
        require(clew::is_valid_utf8("\xEE\x80\x80"), "U+E000 UTF-8 check failed");
        require(clew::is_valid_utf8("\xF4\x8F\xBF\xBF"), "U+10FFFF UTF-8 check failed");

        require(!clew::is_valid_utf8("\xC0\xAF"), "overlong 2-byte UTF-8 not rejected");
        require(!clew::is_valid_utf8("\xE0\x80\xAF"), "overlong 3-byte UTF-8 not rejected");
        require(!clew::is_valid_utf8("\xF0\x80\x80\xAF"), "overlong 4-byte UTF-8 not rejected");
        require(!clew::is_valid_utf8("\xED\xA0\x80"), "UTF-16 high surrogate not rejected");
        require(!clew::is_valid_utf8("\xED\xBF\xBF"), "UTF-16 low surrogate not rejected");
        require(!clew::is_valid_utf8("\xF4\x90\x80\x80"), ">U+10FFFF not rejected");
        require(!clew::is_valid_utf8("\x80"), "lone continuation byte not rejected");
        require(!clew::is_valid_utf8("\xE4\xB8"), "truncated 3-byte UTF-8 not rejected");

        require(clew::is_log_printable_byte(' '), "space should be printable");
        require(clew::is_log_printable_byte('~'), "tilde should be printable");
        require(clew::is_log_printable_byte('\n'), "newline should be printable");
        require(clew::is_log_printable_byte('\t'), "tab should be printable");
        require(clew::is_log_printable_byte(static_cast<char>(0xE7)), "UTF-8 lead byte should be printable");
        require(clew::is_log_printable_byte(static_cast<char>(0x80)), "UTF-8 continuation byte should be printable");
        require(!clew::is_log_printable_byte('\0'), "NUL should not be printable");
        require(!clew::is_log_printable_byte('\r'), "CR should not be printable");
        require(!clew::is_log_printable_byte('\x1b'), "ESC should not be printable");
        require(!clew::is_log_printable_byte('\x7f'), "DEL should not be printable");

        const std::string utf8_sample = "Antigravity.exe 的规则 → OK";
        require(clew::ensure_utf8(utf8_sample) == utf8_sample, "ensure_utf8 valid fast-path failed");

        const std::string raw_invalid = "bad:\xFF\xFE\x80";
        const std::string sanitized_invalid = clew::ensure_utf8(raw_invalid);
        require(clew::is_valid_utf8(sanitized_invalid) && sanitized_invalid.starts_with("bad:"),
                "ensure_utf8 invalid raw bytes did not yield valid UTF-8");

        const std::string gbk_bytes =
            "\xB4\xED\xCE\xF3: \xCF\xB5\xCD\xB3\xD5\xD2\xB2\xBB\xB5\xBD\xD6\xB8\xB6\xA8\xB5\xC4\xCE\xC4\xBC\xFE\xA1\xA3";
        require(!clew::is_valid_utf8(gbk_bytes), "GBK bytes unexpectedly valid UTF-8");
        const std::string gbk_utf8 = clew::ensure_utf8(gbk_bytes, 936u);
        require(gbk_utf8 == "错误: 系统找不到指定的文件。", "CP936 GBK ensure_utf8 conversion failed");

        const std::error_code sys_ec{2, std::system_category()};
        const std::string sys_msg = clew::error_code_message_utf8(sys_ec);
        require(!sys_msg.empty() && clew::is_valid_utf8(sys_msg) &&
                    !sys_msg.ends_with('\r') && !sys_msg.ends_with('\n'),
                "error_code_message_utf8 failed");

        // Real Quill logger configured with make_quill_backend_options()
        auto quill_log = clew::exe_relative("quill_utf8_test.log");
        {
            std::error_code ignore_ec;
            std::filesystem::remove(quill_log, ignore_ec);
        }
        quill::Backend::start(clew::make_quill_backend_options());
        auto file_sink = quill::Frontend::create_or_get_sink<quill::RotatingFileSink>(
            quill_log.string(),
            []() {
                quill::RotatingFileSinkConfig cfg;
                cfg.set_open_mode('w');
                cfg.set_rotation_max_file_size(1024 * 1024);
                cfg.set_max_backup_files(1);
                return cfg;
            }());
        quill::PatternFormatterOptions pattern{
            "%(time) [%(log_level_short_code)] %(message)",
            "%Y-%m-%d %H:%M:%S.%Qus"};
        clew::g_logger = quill::Frontend::create_or_get_logger(
            "log_tail_utf8_test", std::move(file_sink), pattern);
        clew::g_logger->set_log_level(quill::LogLevel::Info);
        const std::string esc_sample = "ctrl:\x1b[31m";
        PC_LOG_INFO("{}", utf8_sample);
        PC_LOG_INFO("{}", esc_sample);
        clew::g_logger->flush_log();
        quill::Backend::stop();

        const auto quill_tail = clew::read_log_tail(quill_log);
        require(quill_tail.exists, "Quill UTF-8 test log file missing");
        require(quill_tail.text.contains(utf8_sample),
                "Quill did not preserve raw UTF-8 text");
        require(!quill_tail.text.contains("\\xE7") && !quill_tail.text.contains("\\xe7") &&
                    !quill_tail.text.contains("\\xE2") && !quill_tail.text.contains("\\xe2"),
                "Quill hex-escaped UTF-8 bytes");
        require(!quill_tail.text.contains('\x1b') &&
                    (quill_tail.text.contains("\\x1B") || quill_tail.text.contains("\\x1b")),
                "Quill did not escape control byte \\x1b");
        {
            std::error_code ignore_ec;
            std::filesystem::remove(quill_log, ignore_ec);
        }

        std::cout << "PASS log tail: missing/empty, CRLF/partial line, Unicode, byte/line bounds, UTF-8 fragment, rotation, fixed service path, utf8_utils, Quill UTF-8" << std::endl;
    } catch (const std::exception& error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
