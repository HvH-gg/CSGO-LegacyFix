#include "mdl_guard.h"

#include "mdl_policy.h"
#include "sys/log.h"

#include <ISmmPlugin.h>
#include <edict.h>
#include <eiface.h>
#include <filesystem.h>
#include <interfaces/interfaces.h>
#include <networkstringtabledefs.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <string>

PLUGIN_GLOBALVARS();
SH_DECL_HOOK3_void(IServerGameDLL, ServerActivate, SH_NOATTRIB, 0, edict_t*, int, int);
SH_DECL_HOOK0_void(IServerGameDLL, LevelShutdown, SH_NOATTRIB, 0);
SH_DECL_EXTERN5(IServerGameClients, ClientConnect, SH_NOATTRIB, 0, bool,
              edict_t*, const char*, const char*, char*, int);
SH_DECL_HOOK4(INetworkStringTable, AddString, SH_NOATTRIB, 0, int,
              bool, const char*, int, const void*);

namespace legacyfix {

bool MdlGuard::install(bool enabled, SourceMM::ISmmAPI* ismm, IServerGameDLL* game,
                       IServerGameClients* clients) {
    if (!enabled) return false;
    if (!ismm || !game || !clients) {
        csgopatch::Log::warn("MDL guard unavailable: game interfaces missing");
        return false;
    }
    files_ = static_cast<IFileSystem*>(ismm->VInterfaceMatch(
        ismm->GetFileSystemFactory(), FILESYSTEM_INTERFACE_VERSION));
    tables_ = static_cast<INetworkStringTableContainer*>(ismm->VInterfaceMatch(
        ismm->GetEngineFactory(), INTERFACENAME_NETWORKSTRINGTABLESERVER));
    if (!files_ || !tables_) {
        csgopatch::Log::warn("MDL guard unavailable: filesystem or string tables missing");
        return false;
    }
    game_ = game;
    clients_ = clients;
    const bool activate = SH_ADD_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                                               &MdlGuard::Hook_ServerActivate, true) != 0;
    const bool shutdown = SH_ADD_HOOK_MEMFUNC(IServerGameDLL, LevelShutdown, game_, this,
                                               &MdlGuard::Hook_LevelShutdown, false) != 0;
    const bool connect = SH_ADD_HOOK_MEMFUNC(IServerGameClients, ClientConnect, clients_, this,
                                              &MdlGuard::Hook_ClientConnect, false) != 0;
    if (!activate || !shutdown || !connect) {
        if (activate) SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                                               &MdlGuard::Hook_ServerActivate, true);
        if (shutdown) SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, LevelShutdown, game_, this,
                                               &MdlGuard::Hook_LevelShutdown, false);
        if (connect) SH_REMOVE_HOOK_MEMFUNC(IServerGameClients, ClientConnect, clients_, this,
                                              &MdlGuard::Hook_ClientConnect, false);
        csgopatch::Log::warn("MDL guard could not hook server lifecycle");
        game_ = nullptr;
        clients_ = nullptr;
        return false;
    }
    installed_ = true;
    attach_tables();  // Also covers loading the plugin after a map has activated.
    csgopatch::Log::info("experimental MDL guard installed");
    return true;
}

void MdlGuard::uninstall() {
    if (!installed_) return;
    detach_tables();
    SH_REMOVE_HOOK_MEMFUNC(IServerGameClients, ClientConnect, clients_, this,
                           &MdlGuard::Hook_ClientConnect, false);
    SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, LevelShutdown, game_, this,
                           &MdlGuard::Hook_LevelShutdown, false);
    SH_REMOVE_HOOK_MEMFUNC(IServerGameDLL, ServerActivate, game_, this,
                           &MdlGuard::Hook_ServerActivate, true);
    installed_ = false;
    game_ = nullptr;
    clients_ = nullptr;
    files_ = nullptr;
    tables_ = nullptr;
}

void MdlGuard::attach_tables() {
    if (!tables_) return;
    detach_tables();
    model_table_ = tables_->FindTable("modelprecache");
    download_table_ = tables_->FindTable("downloadables");
    if (model_table_ && SH_ADD_HOOK_MEMFUNC(INetworkStringTable, AddString, model_table_, this,
                                            &MdlGuard::Hook_AddString, false) == 0)
        model_table_ = nullptr;
    if (download_table_ && SH_ADD_HOOK_MEMFUNC(INetworkStringTable, AddString, download_table_, this,
                                               &MdlGuard::Hook_AddString, false) == 0)
        download_table_ = nullptr;
    if (!model_table_ || !download_table_)
        csgopatch::Log::warn("MDL guard: a required string table is unavailable; MDL coverage incomplete");
    else {
        const auto state = scan_tables(true);
        if (state == ModelState::Unsafe)
            csgopatch::Log::warn("MDL guard: unsafe existing model; new joins will be refused");
        else if (state == ModelState::Unverifiable)
            csgopatch::Log::warn("MDL guard: unverified model; joins allowed, MDL coverage incomplete");
    }
}

void MdlGuard::detach_tables() {
    if (model_table_) {
        SH_REMOVE_HOOK_MEMFUNC(INetworkStringTable, AddString, model_table_, this,
                               &MdlGuard::Hook_AddString, false);
        model_table_ = nullptr;
    }
    if (download_table_) {
        SH_REMOVE_HOOK_MEMFUNC(INetworkStringTable, AddString, download_table_, this,
                               &MdlGuard::Hook_AddString, false);
        download_table_ = nullptr;
    }
}

MdlGuard::ModelState MdlGuard::inspect_file(const char* path, bool log) const {
    if (!safe_mdl_path(path)) {
        if (log) csgopatch::Log::warn("MDL guard: invalid model path %s", path ? path : "<null>");
        return ModelState::Unsafe;
    }
    if (!files_) {
        if (log) csgopatch::Log::warn("MDL guard: filesystem unavailable for %s", path);
        return ModelState::Unverifiable;
    }
    std::string normalized(path);
    for (char& ch : normalized)
        if (ch == '\\') ch = '/';
    FileHandle_t file = files_->Open(normalized.c_str(), "rb", "GAME");
    if (file == FILESYSTEM_INVALID_HANDLE) {
        if (log) csgopatch::Log::warn("MDL guard: cannot open %s (exists=%d)", path,
                                     files_->FileExists(normalized.c_str(), "GAME"));
        return ModelState::Unverifiable;
    }
    const std::size_t size = files_->Size(file);
    std::array<std::uint8_t, 0x194> header{};
    const int read = files_->Read(header.data(), static_cast<int>(header.size()), file);
    files_->Close(file);
    if (read != static_cast<int>(header.size())) {
        if (log) csgopatch::Log::warn("MDL guard: short or unreadable header in %s (read=%d, file=%zu)",
                                     path, read, size);
        return ModelState::Unverifiable;
    }
    const auto state = classify_mdl_header(header.data(), header.size(), size);
    if (state == MdlHeaderState::Dangerous) {
        const std::uint32_t index = std::uint32_t(header[0x190]) |
                                    (std::uint32_t(header[0x191]) << 8) |
                                    (std::uint32_t(header[0x192]) << 16) |
                                    (std::uint32_t(header[0x193]) << 24);
        if (log) csgopatch::Log::warn("MDL guard: unsafe studiohdr2index=%u in %s (file=%zu)",
                                     index, path, size);
        return ModelState::Unsafe;
    }
    if (state == MdlHeaderState::Unverifiable) {
        if (log) csgopatch::Log::warn("MDL guard: unrecognized header in %s (file=%zu, magic=%02x%02x%02x%02x)",
                                     path, size, unsigned(header[0]), unsigned(header[1]),
                                     unsigned(header[2]), unsigned(header[3]));
        return ModelState::Unverifiable;
    }
    return ModelState::Safe;
}

MdlGuard::ModelState MdlGuard::scan_table(INetworkStringTable* table, bool log) const {
    if (!table) {
        if (log) csgopatch::Log::warn("MDL guard: model string table unavailable");
        return ModelState::Unverifiable;
    }
    const int count = table->GetNumStrings();
    if (count < 0 || count > table->GetMaxStrings()) {
        if (log) csgopatch::Log::warn("MDL guard: invalid string count in %s (%d / %d)",
                                     table->GetTableName(), count, table->GetMaxStrings());
        return ModelState::Unverifiable;
    }
    ModelState result = ModelState::Safe;
    for (int i = 0; i < count; ++i) {
        const char* value = table->GetString(i);
        if (!is_mdl_path(value)) continue;
        const auto state = inspect_file(value);
        if (state == ModelState::Unsafe) {
            if (log) {
                inspect_file(value, true);
                csgopatch::Log::warn("MDL guard rejected unsafe %s in %s", value, table->GetTableName());
            }
            return ModelState::Unsafe;
        }
        if (state == ModelState::Unverifiable) {
            if (log && result == ModelState::Safe) inspect_file(value, true);
            result = ModelState::Unverifiable;
        }
    }
    return result;
}

MdlGuard::ModelState MdlGuard::scan_tables(bool log) const {
    const auto models = scan_table(model_table_, log);
    const auto downloads = scan_table(download_table_, log);
    if (models == ModelState::Unsafe || downloads == ModelState::Unsafe) return ModelState::Unsafe;
    if (models == ModelState::Unverifiable || downloads == ModelState::Unverifiable)
        return ModelState::Unverifiable;
    return ModelState::Safe;
}

bool MdlGuard::ready() const {
    return installed_ && scan_tables() == ModelState::Safe;
}

void MdlGuard::Hook_ServerActivate(edict_t*, int, int) {
    attach_tables();
    RETURN_META(MRES_IGNORED);
}

void MdlGuard::Hook_LevelShutdown() {
    detach_tables();
    RETURN_META(MRES_IGNORED);
}

bool MdlGuard::Hook_ClientConnect(edict_t*, const char*, const char*, char* reject, int maxrejectlen) {
    if (scan_tables() == ModelState::Unsafe) {
        scan_tables(true);  // Log the exact reason for an otherwise opaque client rejection.
        if (reject && maxrejectlen > 0)
            std::snprintf(reject, static_cast<std::size_t>(maxrejectlen),
                          "LegacyFix: unsafe model file");
        RETURN_META_VALUE(MRES_SUPERCEDE, false);
    }
    RETURN_META_VALUE(MRES_IGNORED, true);
}

int MdlGuard::Hook_AddString(bool, const char* value, int, const void*) {
    if (is_mdl_path(value)) {
        const auto state = inspect_file(value, true);
        if (state == ModelState::Unsafe) {
            csgopatch::Log::warn("MDL guard blocked unsafe model %s", value);
            RETURN_META_VALUE(MRES_SUPERCEDE, INVALID_STRING_INDEX);
        }
    }
    RETURN_META_VALUE(MRES_IGNORED, INVALID_STRING_INDEX);
}

}  // namespace legacyfix
