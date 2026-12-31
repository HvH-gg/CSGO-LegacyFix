#include "plugin.h"

#include "config.h"
#include "patch/registry.h"
#include "sys/log.h"
#include "server_abi.h"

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
    const char* game_dir = ismm->GetBaseDir();
    if (!engine || !game_dir || !*game_dir) {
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
    if (!config.disable_fastdl)
        csgopatch::Log::warn("FastDL is allowed; files served by sv_downloadurl cannot be verified by the local MDL guard");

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
    const bool old_abi = legacyfix::old_engine_abi();
    csgopatch::Log::info("engine ABI: %s", old_abi ? "2016/2018" : "SDK");
    egress_.install(config.egress, engine, gameclients, ismm->GetCGlobals(), old_abi);
    challenge_.install(config.egress);
    downloads_.install(config.disable_fastdl, ismm, game);
    if (config.disable_fastdl && !egress_.active())
        csgopatch::Log::warn("strict no-HTTP protection is incomplete without the egress guard");
    egress_.set_download_policy(downloads_.active());
    mdl_.install(config.local_mdl, ismm, game, gameclients);
    probe_.install(engine, gameclients, summary, GetVersion(), &egress_, &challenge_, &downloads_, &mdl_, old_abi);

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
