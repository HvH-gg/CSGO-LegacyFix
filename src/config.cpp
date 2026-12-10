#include "config.h"

#include <fstream>
#include <string>

namespace legacyfix {
namespace {

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r");
    return value.substr(first, last - first + 1);
}

}  // namespace

bool parse_plugin_config(std::istream& input, PluginConfig& config, std::string& error) {
    PluginConfig parsed;
    unsigned seen = 0;
    std::size_t line_number = 0;
    std::size_t total_bytes = 0;
    std::string line;
    while (std::getline(input, line)) {
        ++line_number;
        total_bytes += line.size() + 1;
        if (line.size() > 256 || total_bytes > 4096) {
            error = "legacyfix.cfg is too large";
            return false;
        }
        if (line_number == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0)
            line.erase(0, 3);
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos || line.find('=', equals + 1) != std::string::npos) {
            error = "legacyfix.cfg line " + std::to_string(line_number) + ": expected key = 0 or 1";
            return false;
        }
        const auto key = trim(line.substr(0, equals));
        const auto value = trim(line.substr(equals + 1));
        if (value != "0" && value != "1") {
            error = "legacyfix.cfg line " + std::to_string(line_number) + ": expected 0 or 1";
            return false;
        }
        unsigned bit = 0;
        bool* target = nullptr;
        if (key == "egress") { bit = 1; target = &parsed.egress; }
        else if (key == "local_mdl") { bit = 2; target = &parsed.local_mdl; }
        else if (key == "disable_fastdl") { bit = 4; target = &parsed.disable_fastdl; }
        else {
            error = "legacyfix.cfg line " + std::to_string(line_number) + ": unknown setting " + key;
            return false;
        }
        if (seen & bit) {
            error = "legacyfix.cfg line " + std::to_string(line_number) + ": duplicate setting " + key;
            return false;
        }
        seen |= bit;
        *target = value == "1";
    }
    if (input.bad()) {
        error = "could not read legacyfix.cfg";
        return false;
    }
    if (seen != 7) {
        error = "legacyfix.cfg needs egress, local_mdl, and disable_fastdl";
        return false;
    }
    if (parsed.disable_fastdl && !parsed.egress) {
        error = "legacyfix.cfg: disable_fastdl requires egress = 1";
        return false;
    }
    config = parsed;
    return true;
}

bool load_plugin_config(const char* game_dir, PluginConfig& config, std::string& error) {
    if (!game_dir || !*game_dir) {
        error = "game directory unavailable for legacyfix.cfg";
        return false;
    }
    const std::string path = std::string(game_dir) + "/addons/legacyfix/legacyfix.cfg";
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = "cannot open " + path;
        return false;
    }
    return parse_plugin_config(input, config, error);
}

}  // namespace legacyfix
