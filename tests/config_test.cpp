#include "config.h"

#include <cstdio>
#include <sstream>
#include <string>

namespace {

bool parse(const char* text, legacyfix::PluginConfig& config) {
    std::istringstream input(text);
    std::string error;
    return legacyfix::parse_plugin_config(input, config, error);
}

}  // namespace

int main(int argc, char** argv) {
    legacyfix::PluginConfig config;
    if (!parse("# FastDL stays on\negress = 1\nlocal_mdl = 1\ndisable_fastdl = 0\n", config) ||
        !config.egress || !config.local_mdl || config.disable_fastdl) return 1;
    if (!parse("egress=1\nlocal_mdl=1\ndisable_fastdl=1\n", config) ||
        !config.disable_fastdl) return 2;
    if (parse("egress=0\nlocal_mdl=1\ndisable_fastdl=1\n", config)) return 3;
    if (parse("egress=1\nlocal_mdl=1\n", config)) return 4;
    if (parse("egress=1\nlocal_mdl=1\ndisable_fastdl=0\negress=0\n", config)) return 5;
    if (parse("egress=1\nlocal_mdl=1\ndisable_fastdl=0\nunknown=1\n", config)) return 6;
    if (parse("egress=maybe\nlocal_mdl=1\ndisable_fastdl=0\n", config)) return 7;
    if (!parse("\xef\xbb\xbf" "egress=1\r\nlocal_mdl=1\r\ndisable_fastdl=0\r\n", config)) return 8;
    if (argc > 1) {
        std::string error;
        if (!legacyfix::load_plugin_config(argv[1], config, error) ||
            !config.egress || !config.local_mdl || config.disable_fastdl) {
            std::fprintf(stderr, "packaged config: %s\n", error.c_str());
            return 9;
        }
    }
    std::puts("plugin config tests passed");
}
