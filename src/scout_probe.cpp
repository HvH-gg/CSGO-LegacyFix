#include "scout_probe.h"

#include "download_guard.h"
#include "egress_guard.h"
#include "challenge_guard.h"
#include "mdl_guard.h"
#include "patch/registry.h"
#include "sys/log.h"
#include "server_abi.h"

#include <ISmmPlugin.h>
#include <eiface.h>

#include <cstring>

PLUGIN_GLOBALVARS();
SH_DECL_HOOK2_void(IServerGameClients, ClientCommand, SH_NOATTRIB, 0, edict_t*, const CCommand&);

namespace legacyfix {
namespace {

bool valid_nonce(const char* nonce) {
    if (nonce == nullptr || std::strlen(nonce) != 32) return false;
    for (const char* p = nonce; *p; ++p) {
        if ((*p < '0' || *p > '9') && (*p < 'a' || *p > 'f')) return false;
    }
    return true;
}

char status_code(csgopatch::ApplyStatus status) {
    switch (status) {
        case csgopatch::ApplyStatus::Applied: return 'a';
        case csgopatch::ApplyStatus::AlreadyApplied: return 'p';
        case csgopatch::ApplyStatus::NotApplicable: return 'n';
        case csgopatch::ApplyStatus::Failed: return 'f';
    }
    return 'f';
}

}  // namespace

void ScoutProbe::install(IVEngineServer* engine, IServerGameClients* gameclients,
                         const csgopatch::ApplySummary& summary, const char* version,
                         const EgressGuard* egress, const ChallengeGuard* challenge,
                         const DownloadGuard* downloads,
                         const MdlGuard* mdl, bool old_abi) {
    patch_report_.clear();
    for (const auto& outcome : summary.outcomes) {
        if (!patch_report_.empty()) patch_report_ += ',';
        patch_report_ += outcome.id;
        patch_report_ += ':';
        patch_report_ += status_code(outcome.status);
    }
    egress_ = egress;
    challenge_ = challenge;
    downloads_ = downloads;
    mdl_ = mdl;
    version_ = version;
    old_abi_ = old_abi;
    if (!engine || !gameclients) {
        csgopatch::Log::warn("LegacyFix scout probe unavailable: engine or game clients interface missing");
        return;
    }
    const int hook_id = SH_ADD_HOOK_MEMFUNC(IServerGameClients, ClientCommand, gameclients, this,
                                            &ScoutProbe::Hook_ClientCommand, false);
    if (hook_id == 0) {
        csgopatch::Log::warn("LegacyFix scout probe hook could not be installed");
        return;
    }
    engine_ = engine;
    gameclients_ = gameclients;
}

void ScoutProbe::uninstall() {
    if (gameclients_) {
        SH_REMOVE_HOOK_MEMFUNC(IServerGameClients, ClientCommand, gameclients_, this,
                               &ScoutProbe::Hook_ClientCommand, false);
        gameclients_ = nullptr;
    }
    engine_ = nullptr;
    egress_ = nullptr;
    challenge_ = nullptr;
    downloads_ = nullptr;
    mdl_ = nullptr;
}

void ScoutProbe::Hook_ClientCommand(edict_t* client, const CCommand& args) {
    if (args.ArgC() != 2 || std::strcmp(args.Arg(0), "legacyfix_probe") != 0)
        RETURN_META(MRES_IGNORED);
    const char* nonce = args.Arg(1);
    if (valid_nonce(nonce) && engine_) {
        const bool egress = egress_ && egress_->guards_client(client);
        const bool challenge = challenge_ && challenge_->active();
        const bool local_mdl = mdl_ && mdl_->ready();
        const bool no_http = egress && downloads_ && downloads_->active();
        const std::string report = patch_report_ +
            ",egress-hooks:" + (egress ? "a" : "n") +
            ",challenge-egress:" + (challenge ? "a" : "n") +
            ",local-mdl-scan:" + (local_mdl ? "a" : "n") +
            ",http-infoleak-server:" + (no_http ? "a" : "n") +
            ",mdl-studiohdr2-server:" + (no_http && local_mdl ? "a" : "n");
        const std::string response = std::string("legacyfix/1 ") + nonce + ' ' + version_ + ' ' + report + '\n';
        client_printf(engine_, client, response.c_str(), old_abi_);
    }
    RETURN_META(MRES_SUPERCEDE);
}

}  // namespace legacyfix
