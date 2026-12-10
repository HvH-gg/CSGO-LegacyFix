#pragma once

#include <istream>
#include <string>

namespace legacyfix {

struct PluginConfig {
    bool egress = true;
    bool local_mdl = true;
    bool disable_fastdl = false;
};

// Requires each known setting exactly once; a typo must not silently change
// which protections run on a server.
bool parse_plugin_config(std::istream& input, PluginConfig& config, std::string& error);
bool load_plugin_config(const char* game_dir, PluginConfig& config, std::string& error);

}  // namespace legacyfix
