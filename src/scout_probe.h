#pragma once

#include <string>

class IVEngineServer;
class IServerGameClients;
class CCommand;
struct edict_t;
namespace csgopatch { struct ApplySummary; }

namespace legacyfix {
class EgressGuard;
class ChallengeGuard;
class DownloadGuard;
class MdlGuard;

// Answers a scout's nonce challenge with the patch registry's actual results.
class ScoutProbe {
public:
    void install(IVEngineServer* engine, IServerGameClients* gameclients,
                 const csgopatch::ApplySummary& summary, const char* version,
                 const EgressGuard* egress, const ChallengeGuard* challenge,
                 const DownloadGuard* downloads,
                 const MdlGuard* mdl, bool old_abi);
    void uninstall();
    void Hook_ClientCommand(edict_t* client, const CCommand& args);

private:
    IVEngineServer* engine_ = nullptr;
    bool old_abi_ = false;
    IServerGameClients* gameclients_ = nullptr;
    std::string version_;
    std::string patch_report_;
    const EgressGuard* egress_ = nullptr;
    const ChallengeGuard* challenge_ = nullptr;
    const DownloadGuard* downloads_ = nullptr;
    const MdlGuard* mdl_ = nullptr;
};

}  // namespace legacyfix
