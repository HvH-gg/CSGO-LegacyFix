#include "plugin.h"

#include "config.h"
#include "patch/registry.h"
#include "sys/log.h"

#include <edict.h>
#include <eiface.h>

#include <cstdio>
#include <cstring>
#include <string>

VulnPatchPlugin g_VulnPatchPlugin;
PLUGIN_EXPOSE(VulnPatchPlugin, g_VulnPatchPlugin);

bool VulnPatchPlugin::Load(PluginId id, ISmmAPI* ismm, char* error, size_t maxlen, bool late) {
    PLUGIN_SAVEVARS();

    auto* engine = static_cast<IVEngineServer*>(
        ismm->VInterfaceMatch(ismm->GetEngineFactory(), INTERFACEVERSION_VENGINESERVER));
    char game_dir[4096]{};
    if (engine) engine->GetGameDir(game_dir, sizeof(game_dir));
    if (!engine || !std::memchr(game_dir, 0, sizeof(game_dir)) || game_dir[0] == '\0') {
        if (error && maxlen) std::snprintf(error, maxlen, "LegacyFix cannot determine game directory");
        return false;
    }
    legacyfix::PluginConfig config;
    std::string config_error;
    if (!legacyfix::load_plugin_config(game_dir, config, config_error)) {
        csgopatch::Log::error("%s", config_error.c_str());
        if (error && maxlen) std::snprintf(error, maxlen, "%s", config_error.c_str());
        return false;
    }
    csgopatch::Log::info("config: egress=%d local_mdl=%d disable_fastdl=%d",
                         config.egress, config.local_mdl, config.disable_fastdl);

    // Every binary patch validates the live engine before changing it.
    csgopatch::PatchRegistry registry = csgopatch::PatchRegistry::with_server_patches();
    const csgopatch::ApplySummary summary = registry.apply_all();
#if defined(_WIN32)
    parser_guard_installed_ = summary.applied > 0 || summary.already > 0;
#endif
    csgopatch::Log::info("server vuln patch: %d applied, %d already, %d n/a, %d failed",
                         summary.applied, summary.already, summary.not_applicable, summary.failed);
    if (!summary.clean())
        csgopatch::Log::error("server vuln patch: one or more patches FAILED to apply");

    auto* gameclients = static_cast<IServerGameClients*>(
        ismm->VInterfaceMatch(ismm->GetServerFactory(), INTERFACEVERSION_SERVERGAMECLIENTS, 0));
    auto* game = static_cast<IServerGameDLL*>(
        ismm->VInterfaceMatch(ismm->GetServerFactory(), INTERFACEVERSION_SERVERGAMEDLL, 0));
    egress_.install(config.egress, engine, gameclients, ismm->GetCGlobals());
    challenge_.install(config.egress);
    downloads_.install(config.disable_fastdl, ismm, game);
    if (config.disable_fastdl && !egress_.active())
        csgopatch::Log::warn("strict no-HTTP protection is incomplete without the egress guard");
    egress_.set_download_policy(downloads_.active());
    mdl_.install(config.local_mdl, ismm, game, gameclients);
    probe_.install(engine, gameclients, summary, GetVersion(), &egress_, &challenge_, &downloads_, &mdl_);

    (void)id;
    (void)late;
    if (error != nullptr && maxlen > 0) error[0] = '\0';
    return true;
}

bool VulnPatchPlugin::Unload(char* error, size_t maxlen) {
    if (challenge_.has_hooks()) {
        if (error != nullptr && maxlen > 0)
            std::snprintf(error, maxlen, "restart the server to remove legacyfix's packet hooks");
        return false;
    }
    if (egress_.has_hooked_channels()) {
        if (error != nullptr && maxlen > 0)
            std::snprintf(error, maxlen, "restart the server to remove legacyfix while clients are connected");
        return false;
    }
#if defined(_WIN32)
    // The engine vtable still points at the parser guard in this DLL.
    if (parser_guard_installed_) {
        if (error != nullptr && maxlen > 0)
            std::snprintf(error, maxlen, "restart the server to remove legacyfix safely");
        return false;
    }
#endif
    probe_.uninstall();
    mdl_.uninstall();
    downloads_.uninstall();
    egress_.uninstall();
    if (error != nullptr && maxlen > 0) error[0] = '\0';
    return true;
}
