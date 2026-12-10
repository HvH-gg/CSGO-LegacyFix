#pragma once

namespace SourceMM { class ISmmAPI; }
class IServerGameDLL;
class ICvar;
class ConVar;
class IConVar;
struct edict_t;

namespace legacyfix {

// Keeps the replicated FastDL URL empty, so this server does not steer clients
// into the legacy HTTP download path used by the information leak.
class DownloadGuard {
public:
    bool install(bool enabled, SourceMM::ISmmAPI* ismm, IServerGameDLL* game);
    void uninstall();
    bool active() const { return installed_; }

    void Hook_ServerActivate(edict_t* edicts, int count, int max_clients);
    void Hook_GameFrame(bool simulating);

private:
    static void OnCvarChanged(IConVar* var, const char* old_value, float old_float);
    void enforce();

    IServerGameDLL* game_ = nullptr;
    ICvar* cvar_ = nullptr;
    ConVar* url_ = nullptr;
    bool installed_ = false;
    bool enforcing_ = false;
};

}  // namespace legacyfix
