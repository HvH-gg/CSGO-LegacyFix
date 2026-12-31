#pragma once

#include <eiface.h>

namespace legacyfix {

// The verified 2016/2018 Linux engines place these two IVEngineServer methods
// one slot before the pinned SDK's layout.
bool old_engine_abi();

inline INetChannelInfo* player_net_info(IVEngineServer* engine, int index, bool old_abi) {
#if defined(_WIN32)
    (void)old_abi;
    return engine->GetPlayerNetInfo(index);
#else
    if (!old_abi) return engine->GetPlayerNetInfo(index);
    using Fn = INetChannelInfo* (*)(IVEngineServer*, int);
    return reinterpret_cast<Fn>((*reinterpret_cast<void***>(engine))[21])(engine, index);
#endif
}

inline void client_printf(IVEngineServer* engine, edict_t* client, const char* text, bool old_abi) {
#if defined(_WIN32)
    (void)old_abi;
    engine->ClientPrintf(client, text);
#else
    if (!old_abi) return engine->ClientPrintf(client, text);
    using Fn = void (*)(IVEngineServer*, edict_t*, const char*);
    reinterpret_cast<Fn>((*reinterpret_cast<void***>(engine))[46])(engine, client, text);
#endif
}

}  // namespace legacyfix
