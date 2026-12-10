#pragma once

namespace SourceMM { class ISmmAPI; }
class IServerGameDLL;
class IServerGameClients;
class IFileSystem;
class INetworkStringTableContainer;
class INetworkStringTable;
struct edict_t;

namespace legacyfix {

// Blocks unsafe local .mdl files from the server's model and download tables.
class MdlGuard {
public:
    bool install(bool enabled, SourceMM::ISmmAPI* ismm, IServerGameDLL* game,
                 IServerGameClients* clients);
    void uninstall();
    bool active() const { return installed_; }
    bool ready() const;

    void Hook_ServerActivate(edict_t* edicts, int count, int max_clients);
    void Hook_LevelShutdown();
    bool Hook_ClientConnect(edict_t* client, const char* name, const char* address,
                            char* reject, int maxrejectlen);
    int Hook_AddString(bool server, const char* value, int length, const void* userdata);

private:
    enum class ModelState { Safe, Unverifiable, Unsafe };
    ModelState inspect_file(const char* path, bool log = false) const;
    ModelState scan_table(INetworkStringTable* table, bool log) const;
    ModelState scan_tables(bool log = false) const;
    void attach_tables();
    void detach_tables();

    IServerGameDLL* game_ = nullptr;
    IServerGameClients* clients_ = nullptr;
    IFileSystem* files_ = nullptr;
    INetworkStringTableContainer* tables_ = nullptr;
    INetworkStringTable* model_table_ = nullptr;
    INetworkStringTable* download_table_ = nullptr;
    bool installed_ = false;
};

}  // namespace legacyfix
