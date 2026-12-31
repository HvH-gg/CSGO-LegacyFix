#include "server_abi.h"

#if !defined(_WIN32)
#include <link.h>
#include <cstring>
#endif

namespace legacyfix {

#if defined(_WIN32)
bool old_engine_abi() { return false; }
#else
namespace {

constexpr unsigned char kOldBuildIds[][20] = {
    {0xc6,0xeb,0xa0,0xf3,0x22,0x8b,0x5d,0x88,0xef,0x2f,0xb9,0x27,0xb8,0x56,0xcd,0xa6,0xb6,0xb8,0x0d,0x9c}, // 2016
    {0xea,0x56,0x0b,0xf3,0x86,0x52,0x03,0xfe,0x94,0xdb,0x9c,0xa1,0xed,0x88,0x76,0x16,0xf6,0x57,0xfc,0x95}, // 2018
};

int check_engine(dl_phdr_info* info, size_t, void* result) {
    const char* path = info->dlpi_name;
    const char* name = std::strrchr(path, '/');
    name = name ? name + 1 : path;
    if (std::strcmp(name, "engine.so") != 0) return 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto& phdr = info->dlpi_phdr[i];
        if (phdr.p_type != PT_NOTE) continue;
        const auto* at = reinterpret_cast<const unsigned char*>(info->dlpi_addr + phdr.p_vaddr);
        const auto* end = at + phdr.p_memsz;
        while (at + sizeof(ElfW(Nhdr)) <= end) {
            const auto* note = reinterpret_cast<const ElfW(Nhdr)*>(at);
            const size_t namesz = (note->n_namesz + 3u) & ~size_t(3);
            const size_t descsz = (note->n_descsz + 3u) & ~size_t(3);
            if (namesz > static_cast<size_t>(end - at) - sizeof(*note) ||
                descsz > static_cast<size_t>(end - at) - sizeof(*note) - namesz) break;
            const auto* name_at = at + sizeof(*note);
            const auto* desc = name_at + namesz;
            if (note->n_type == NT_GNU_BUILD_ID && note->n_namesz == 4 &&
                std::memcmp(name_at, "GNU", 4) == 0 && note->n_descsz == 20) {
                for (const auto& id : kOldBuildIds)
                    if (std::memcmp(desc, id, 20) == 0) *static_cast<bool*>(result) = true;
                return 1;
            }
            at = desc + descsz;
        }
    }
    return 1;
}
}  // namespace

bool old_engine_abi() {
    bool old = false;
    dl_iterate_phdr(&check_engine, &old);
    return old;
}
#endif

}  // namespace legacyfix
