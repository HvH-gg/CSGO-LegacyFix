#include "egress_guard.h"

#include "egress_policy.h"
#include "sys/log.h"
#include "server_abi.h"

#include <ISmmPlugin.h>
#include <edict.h>
#include <eiface.h>
#include <inetchannel.h>
#include <inetmessage.h>

#include <cstdint>
#include <cstring>
#include <vector>

PLUGIN_GLOBALVARS();
SH_DECL_HOOK5(IServerGameClients, ClientConnect, SH_NOATTRIB, 0, bool,
              edict_t*, const char*, const char*, char*, int);
SH_DECL_HOOK1_void(IServerGameClients, ClientDisconnect, SH_NOATTRIB, 0, edict_t*);
SH_DECL_HOOK3(INetChannel, SendNetMsg, SH_NOATTRIB, 0, bool, INetMessage&, bool, bool);
SH_DECL_HOOK2(INetChannel, SendData, SH_NOATTRIB, 0, bool, bf_write&, bool);
// The 2016/2018 CNetChan vtable has two extra slots before these methods.
SH_DECL_MANUALHOOK3(LegacySendNetMsg, 43, 0, 0, bool, INetMessage&, bool, bool);
SH_DECL_MANUALHOOK2(LegacySendData, 44, 0, 0, bool, bf_write&, bool);

namespace legacyfix {
namespace {

bool read_varint(const unsigned char*& at, const unsigned char* end, std::uint64_t& value) {
    value = 0;
    for (unsigned shift = 0; shift < 70 && at < end; shift += 7) {
        const unsigned char byte = *at++;
        if (shift == 63 && byte > 1) return false;
        value |= std::uint64_t(byte & 0x7f) << shift;
        if ((byte & 0x80) == 0) return true;
    }
    return false;
}

bool guarded_type(int type, bool strict_downloads) {
    return type == 2 || (strict_downloads && type == 6) || type == 10 ||
           type == 12 || type == 14 || type == 22;
}

void log_first_inspection(std::atomic<unsigned>& inspected_types, int type, const char* path) {
    const unsigned bit = 1u << type;
    if ((inspected_types.fetch_or(bit) & bit) == 0)
        csgopatch::Log::info("experimental egress inspected outgoing type %d via %s", type, path);
}

bool safe_serialized_message(INetMessage& message, bool strict_downloads) {
    const int type = message.GetType();
    if (!guarded_type(type, strict_downloads)) return true;
    const std::size_t size = message.GetSize();
    if (size > 1024 * 1024 - 64) return false;
    std::vector<unsigned char> bytes((size < 256 ? 256 : size) + 64);
    bf_write buffer(bytes.data(), static_cast<int>(bytes.size()));
    if (!message.WriteToBuffer(buffer) || buffer.IsOverflowed() || (buffer.GetNumBitsWritten() & 7) != 0)
        return false;
    const auto* at = bytes.data();
    const auto* end = at + buffer.GetNumBytesWritten();
    std::uint64_t encoded_type, payload_size;
    if (!read_varint(at, end, encoded_type) || encoded_type != static_cast<std::uint64_t>(type) ||
        !read_varint(at, end, payload_size) || payload_size != static_cast<std::uint64_t>(end - at))
        return false;
    return safe_outgoing_message(type, at, static_cast<std::size_t>(payload_size));
}

}  // namespace

void EgressGuard::install(bool enabled, IVEngineServer* engine, IServerGameClients* gameclients,
                          CGlobalVars* globals, bool old_abi) {
    if (!enabled) return;
    if (!engine || !gameclients || !globals) {
        csgopatch::Log::warn("experimental egress guard unavailable: engine interfaces missing");
        return;
    }
    engine_ = engine;
    gameclients_ = gameclients;
    globals_ = globals;
    old_abi_ = old_abi;
    connect_hooked_ = SH_ADD_HOOK_MEMFUNC(IServerGameClients, ClientConnect, gameclients_, this,
                                          &EgressGuard::Hook_ClientConnect, true) != 0;
    disconnect_hooked_ = SH_ADD_HOOK_MEMFUNC(IServerGameClients, ClientDisconnect, gameclients_, this,
                                             &EgressGuard::Hook_ClientDisconnect, false) != 0;
    if (!connect_hooked_ || !disconnect_hooked_) {
        csgopatch::Log::warn("experimental egress guard could not hook client lifecycle");
        uninstall();
        return;
    }
    csgopatch::Log::info("experimental egress guard installed on client lifecycle");
    for (int index = 1; index <= globals_->maxClients; ++index)
        attach_channel(static_cast<INetChannel*>(player_net_info(engine_, index, old_abi_)));
}

void EgressGuard::uninstall() {
    // The owner refuses unload while any channel still points into this DLL.
    if (!channels_.empty()) return;
    if (connect_hooked_) {
        SH_REMOVE_HOOK_MEMFUNC(IServerGameClients, ClientConnect, gameclients_, this,
                               &EgressGuard::Hook_ClientConnect, true);
        connect_hooked_ = false;
    }
    if (disconnect_hooked_) {
        SH_REMOVE_HOOK_MEMFUNC(IServerGameClients, ClientDisconnect, gameclients_, this,
                               &EgressGuard::Hook_ClientDisconnect, false);
        disconnect_hooked_ = false;
    }
    engine_ = nullptr;
    gameclients_ = nullptr;
    globals_ = nullptr;
}

INetChannel* EgressGuard::player_channel(edict_t* client) const {
    if (!engine_ || !globals_ || !client || !globals_->pEdicts) return nullptr;
    const auto index = client - globals_->pEdicts;
    if (index < 1 || index > globals_->maxClients) return nullptr;
    return static_cast<INetChannel*>(player_net_info(engine_, static_cast<int>(index), old_abi_));
}

bool EgressGuard::guards_client(edict_t* client) const {
    auto* channel = player_channel(client);
    return active() && channel && channels_.count(channel) != 0;
}

void EgressGuard::attach_channel(INetChannel* channel) {
    if (!channel || channels_.count(channel)) return;
    const int message_hook = old_abi_
        ? SH_ADD_MANUALHOOK_MEMFUNC(LegacySendNetMsg, channel, this, &EgressGuard::Hook_SendNetMsg, false)
        : SH_ADD_HOOK_MEMFUNC(INetChannel, SendNetMsg, channel, this, &EgressGuard::Hook_SendNetMsg, false);
    const int data_hook = old_abi_
        ? SH_ADD_MANUALHOOK_MEMFUNC(LegacySendData, channel, this, &EgressGuard::Hook_SendData, false)
        : SH_ADD_HOOK_MEMFUNC(INetChannel, SendData, channel, this, &EgressGuard::Hook_SendData, false);
    if (message_hook != 0 && data_hook != 0) {
        channels_.insert(channel);
        return;
    }
    if (message_hook != 0) remove_message_hook(channel);
    if (data_hook != 0) remove_data_hook(channel);
    csgopatch::Log::warn("could not hook outgoing net messages for a client");
}

void EgressGuard::remove_message_hook(INetChannel* channel) {
    if (old_abi_)
        SH_REMOVE_MANUALHOOK_MEMFUNC(LegacySendNetMsg, channel, this, &EgressGuard::Hook_SendNetMsg, false);
    else
        SH_REMOVE_HOOK_MEMFUNC(INetChannel, SendNetMsg, channel, this, &EgressGuard::Hook_SendNetMsg, false);
}

void EgressGuard::remove_data_hook(INetChannel* channel) {
    if (old_abi_)
        SH_REMOVE_MANUALHOOK_MEMFUNC(LegacySendData, channel, this, &EgressGuard::Hook_SendData, false);
    else
        SH_REMOVE_HOOK_MEMFUNC(INetChannel, SendData, channel, this, &EgressGuard::Hook_SendData, false);
}

bool EgressGuard::Hook_ClientConnect(edict_t* client, const char*, const char*, char*, int) {
    if (META_RESULT_ORIG_RET(bool)) attach_channel(player_channel(client));
    RETURN_META_VALUE(MRES_IGNORED, true);
}

void EgressGuard::Hook_ClientDisconnect(edict_t* client) {
    if (auto* channel = player_channel(client); channel && channels_.erase(channel)) {
        remove_message_hook(channel);
        remove_data_hook(channel);
    }
    RETURN_META(MRES_IGNORED);
}

bool EgressGuard::Hook_SendNetMsg(INetMessage& message, bool, bool) {
    const int type = message.GetType();
    if (guarded_type(type, strict_downloads_)) log_first_inspection(inspected_types_, type, "SendNetMsg");
    if (!safe_serialized_message(message, strict_downloads_)) {
        csgopatch::Log::warn("dropped unsafe outgoing %s", message.GetName());
        RETURN_META_VALUE(MRES_SUPERCEDE, false);
    }
    RETURN_META_VALUE(MRES_IGNORED, true);
}

bool EgressGuard::Hook_SendData(bf_write& data, bool) {
    // Some signon messages are serialized before a client connects and reach
    // this path without passing through SendNetMsg.
    const int bits = data.GetNumBitsWritten();
    if (bits <= 0 || (bits & 7) != 0 || data.IsOverflowed() || !data.GetBasePointer())
        RETURN_META_VALUE(MRES_IGNORED, true);
    const StreamInspection result = inspect_outgoing_stream(data.GetBasePointer(),
                                                             static_cast<std::size_t>(bits / 8),
                                                             strict_downloads_);
    if (!result.framed) RETURN_META_VALUE(MRES_IGNORED, true);
    for (int type : {2, 6, 10, 12, 14, 22}) {
        if (result.inspected_types & (1u << type))
            log_first_inspection(inspected_types_, type, "SendData");
    }
    if (!result.safe) {
        csgopatch::Log::warn("dropped unsafe outgoing type %d from SendData", result.rejected_type);
        RETURN_META_VALUE(MRES_SUPERCEDE, false);
    }
    RETURN_META_VALUE(MRES_IGNORED, true);
}

}  // namespace legacyfix
