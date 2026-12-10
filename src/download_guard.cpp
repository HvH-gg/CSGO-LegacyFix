#include "download_guard.h"

#include "sys/log.h"

#include <ISmmPlugin.h>
#include <eiface.h>
#include <icvar.h>
#include <interfaces/interfaces.h>
#include <tier1/convar.h>

#include <cstring>

PLUGIN_GLOBALVARS();
SH_DECL_EXTERN3_void(IServerGameDLL, ServerActivate, SH_NOATTRIB, 0, edict_t*, int, int);
SH_DECL_HOOK1_void(IServerGameDLL, GameFrame, SH_NOATTRIB, 0, bool);

namespace legacyfix {
namespace {
DownloadGuard* active_guard = nullptr;
}

bool DownloadGuard::install(bool enabled, SourceMM::ISmmAPI* ismm, IServerGameDLL* game) {
    if (!enabled) return false;
    if (!ismm || !game) {
        csgopatch::Log::warn("download guard unavailable: game interface missing");
        return false;
    }
    cvar_ = static_cast<ICvar*>(ismm->VInterfaceMatch(
        ismm->GetEngineFactory(), CVAR_INTERFACE_VERSION));
    url_ = cvar_ ? cvar_->FindVar("sv_downloadurl") : nullptr;
    if (!url_) {
        csgopatch::Log::warn("download guard unavailable: sv_downloadurl missing");
        return false;
    }
    game_ = game;
    const bool activate = SH_ADD_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                                               &DownloadGuard::Hook_ServerActivate, true) != 0;
    const bool frame = SH_ADD_HOOK_MEMFUNC(IServerGameDLL, GameFrame, game_, this,
                                            &DownloadGuard::Hook_GameFrame, true) != 0;
    if (!activate || !frame) {
        if (activate) SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                                               &DownloadGuard::Hook_ServerActivate, true);
        if (frame) SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, GameFrame, game_, this,
                                            &DownloadGuard::Hook_GameFrame, true);
        csgopatch::Log::warn("download guard could not hook server lifecycle");
        game_ = nullptr;
        return false;
    }
    installed_ = true;
    active_guard = this;
    cvar_->InstallGlobalChangeCallback(&DownloadGuard::OnCvarChanged);
    enforce();
    csgopatch::Log::info("experimental download guard installed; FastDL disabled");
    return true;
}

void DownloadGuard::uninstall() {
    if (!installed_) return;
    cvar_->RemoveGlobalChangeCallback(&DownloadGuard::OnCvarChanged);
    active_guard = nullptr;
    SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, GameFrame, game_, this,
                           &DownloadGuard::Hook_GameFrame, true);
    SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                           &DownloadGuard::Hook_ServerActivate, true);
    installed_ = false;
    game_ = nullptr;
    url_ = nullptr;
    cvar_ = nullptr;
}

void DownloadGuard::enforce() {
    if (!url_ || enforcing_ || url_->GetString()[0] == '\0') return;
    enforcing_ = true;
    url_->SetValue("");
    enforcing_ = false;
    csgopatch::Log::warn("cleared sv_downloadurl to prevent legacy HTTP downloads");
}

void DownloadGuard::OnCvarChanged(IConVar* var, const char*, float) {
    if (active_guard && var == active_guard->url_)
        active_guard->enforce();
}

void DownloadGuard::Hook_ServerActivate(edict_t*, int, int) {
    enforce();
    RETURN_META(MRES_IGNORED);
}

void DownloadGuard::Hook_GameFrame(bool) {
    enforce();
    RETURN_META(MRES_IGNORED);
}

}  // namespace legacyfix
