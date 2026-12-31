#pragma once

#include <atomic>
#include <unordered_set>

class IVEngineServer;
class IServerGameClients;
class CGlobalVars;
class INetChannel;
class INetMessage;
class bf_write;
struct edict_t;

namespace legacyfix {

// Hooks client netchannels for the experimental outgoing protobuf checks.
class EgressGuard {
public:
    void install(bool enabled, IVEngineServer* engine, IServerGameClients* gameclients,
                 CGlobalVars* globals, bool old_abi);
    void uninstall();
    bool active() const { return connect_hooked_ && disconnect_hooked_; }
    bool guards_client(edict_t* client) const;
    void set_download_policy(bool enabled) { strict_downloads_ = enabled; }
    bool has_hooked_channels() const { return !channels_.empty(); }

    bool Hook_ClientConnect(edict_t* client, const char* name, const char* address,
                            char* reject, int maxrejectlen);
    void Hook_ClientDisconnect(edict_t* client);
    bool Hook_SendNetMsg(INetMessage& message, bool forceReliable, bool voice);
    bool Hook_SendData(bf_write& data, bool reliable);

private:
    INetChannel* player_channel(edict_t* client) const;
    void attach_channel(INetChannel* channel);
    void remove_message_hook(INetChannel* channel);
    void remove_data_hook(INetChannel* channel);

    IVEngineServer* engine_ = nullptr;
    IServerGameClients* gameclients_ = nullptr;
    CGlobalVars* globals_ = nullptr;
    bool connect_hooked_ = false;
    bool disconnect_hooked_ = false;
    std::atomic<unsigned> inspected_types_{0};
    bool strict_downloads_ = false;
    bool old_abi_ = false;
    std::unordered_set<INetChannel*> channels_;
};

}  // namespace legacyfix
