#include "challenge_guard.h"

#include "challenge_policy.h"
#include "sys/log.h"
#include "sys/memory.h"
#include "sys/module.h"

#include <array>
#include <cstdint>
#include <cstring>

#if defined(_WIN32)
#include <winsock2.h>
#include <windows.h>
#else
#include <cerrno>
#include <elf.h>
#include <link.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <vector>
#endif

namespace legacyfix {
namespace {

constexpr std::size_t kMaxChallengePacket = 4096;
constexpr std::uint8_t kChallengePrefix[5] = {0xff, 0xff, 0xff, 0xff, 'A'};

template <typename Length, typename Data>
bool safe_scattered(std::size_t count, Length length_at, Data data_at) {
    std::uint8_t prefix[5]{};
    std::size_t seen = 0;
    for (std::size_t i = 0; i < count && seen < sizeof(prefix); ++i) {
        const auto size = length_at(i);
        const auto* data = data_at(i);
        if (size != 0 && !data) return false;
        const auto take = size < sizeof(prefix) - seen ? size : sizeof(prefix) - seen;
        if (take) std::memcpy(prefix + seen, data, take);
        seen += take;
    }
    if (seen < sizeof(prefix) || std::memcmp(prefix, kChallengePrefix, sizeof(prefix)) != 0)
        return true;

    std::array<std::uint8_t, kMaxChallengePacket> packet{};
    std::size_t total = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto size = length_at(i);
        const auto* data = data_at(i);
        if (size > packet.size() - total || (size != 0 && !data)) return false;
        if (size) std::memcpy(packet.data() + total, data, size);
        total += size;
    }
    return safe_challenge_datagram(packet.data(), total);
}

#if defined(_WIN32)

using SendTo = decltype(&WSASendTo);
SendTo original_sendto = nullptr;

int WSAAPI checked_sendto(SOCKET socket, LPWSABUF buffers, DWORD count, LPDWORD sent,
                          DWORD flags, const sockaddr* address, int address_length,
                          LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    if (!buffers || !safe_scattered(count,
            [buffers](std::size_t i) { return static_cast<std::size_t>(buffers[i].len); },
            [buffers](std::size_t i) { return reinterpret_cast<const std::uint8_t*>(buffers[i].buf); })) {
        csgopatch::Log::warn("dropped unsafe outgoing S2C_CHALLENGE");
        WSASetLastError(WSAEMSGSIZE);
        return SOCKET_ERROR;
    }
    return original_sendto(socket, buffers, count, sent, flags, address, address_length,
                           overlapped, completion);
}

bool inside(const csgopatch::CodeSpan& image, std::uint32_t rva, std::size_t size) {
    return rva <= image.size && size <= image.size - rva;
}

bool hook_engine_sendto() {
    const auto image = csgopatch::module_image(L"engine.dll");
    if (image.empty() || image.size < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        !inside(image, static_cast<std::uint32_t>(dos->e_lfanew), sizeof(IMAGE_NT_HEADERS32))) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(image.data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;
    const auto imports = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!inside(image, imports.VirtualAddress, imports.Size) || imports.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR))
        return false;
    for (std::size_t i = 0; i < imports.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR); ++i) {
        const auto* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            image.data + imports.VirtualAddress + i * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (descriptor->Name == 0) break;
        if (!inside(image, descriptor->Name, 16)) continue;
        const char* dll = reinterpret_cast<const char*>(image.data + descriptor->Name);
        if (_stricmp(dll, "WS2_32.dll") != 0 || descriptor->OriginalFirstThunk == 0) continue;
        for (std::size_t j = 0; j < image.size / sizeof(IMAGE_THUNK_DATA32); ++j) {
            const auto offset = static_cast<std::uint64_t>(j) * sizeof(IMAGE_THUNK_DATA32);
            if (offset > UINT32_MAX ||
                offset > UINT32_MAX - descriptor->OriginalFirstThunk ||
                offset > UINT32_MAX - descriptor->FirstThunk ||
                !inside(image, descriptor->OriginalFirstThunk + static_cast<std::uint32_t>(offset),
                        sizeof(IMAGE_THUNK_DATA32)) ||
                !inside(image, descriptor->FirstThunk + static_cast<std::uint32_t>(offset),
                        sizeof(IMAGE_THUNK_DATA32))) return false;
            const auto* name_thunk = reinterpret_cast<const IMAGE_THUNK_DATA32*>(
                image.data + descriptor->OriginalFirstThunk + offset);
            auto* call_thunk = reinterpret_cast<IMAGE_THUNK_DATA32*>(
                image.data + descriptor->FirstThunk + offset);
            if (name_thunk->u1.AddressOfData == 0) break;
            if (IMAGE_SNAP_BY_ORDINAL32(name_thunk->u1.Ordinal) ||
                !inside(image, name_thunk->u1.AddressOfData, sizeof(IMAGE_IMPORT_BY_NAME) + 10)) continue;
            const auto* imported = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                image.data + name_thunk->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(imported->Name), "WSASendTo") != 0) continue;
            original_sendto = reinterpret_cast<SendTo>(call_thunk->u1.Function);
            if (!original_sendto || original_sendto == &checked_sendto) return false;
            const auto replacement = reinterpret_cast<std::uintptr_t>(&checked_sendto);
            return csgopatch::write_code(&call_thunk->u1.Function, &replacement, sizeof(replacement));
        }
    }
    return false;
}

#else

using Send = ssize_t (*)(int, const void*, std::size_t, int);
using SendTo = ssize_t (*)(int, const void*, std::size_t, int, const sockaddr*, socklen_t);
using SendMsg = ssize_t (*)(int, const msghdr*, int);
Send original_send = nullptr;
SendTo original_sendto = nullptr;
SendMsg original_sendmsg = nullptr;

ssize_t checked_send(int socket, const void* data, std::size_t length, int flags) {
    if (!safe_challenge_datagram(static_cast<const std::uint8_t*>(data), length)) {
        csgopatch::Log::warn("dropped unsafe outgoing S2C_CHALLENGE");
        errno = EMSGSIZE;
        return -1;
    }
    return original_send(socket, data, length, flags);
}

ssize_t checked_sendto(int socket, const void* data, std::size_t length, int flags,
                       const sockaddr* address, socklen_t address_length) {
    if (!safe_challenge_datagram(static_cast<const std::uint8_t*>(data), length)) {
        csgopatch::Log::warn("dropped unsafe outgoing S2C_CHALLENGE");
        errno = EMSGSIZE;
        return -1;
    }
    return original_sendto(socket, data, length, flags, address, address_length);
}

ssize_t checked_sendmsg(int socket, const msghdr* message, int flags) {
    if (!message || (message->msg_iovlen && !message->msg_iov) ||
        !safe_scattered(message->msg_iovlen,
            [message](std::size_t i) { return message->msg_iov[i].iov_len; },
            [message](std::size_t i) {
                return static_cast<const std::uint8_t*>(message->msg_iov[i].iov_base);
            })) {
        csgopatch::Log::warn("dropped unsafe outgoing S2C_CHALLENGE");
        errno = EMSGSIZE;
        return -1;
    }
    return original_sendmsg(socket, message, flags);
}

struct RelocationSite {
    std::uint8_t* displacement = nullptr;
    const char* name = nullptr;
    void* target = nullptr;
};

bool engine_name(const char* name) {
    if (!name) return false;
    const char* slash = std::strrchr(name, '/');
    const char* file = slash ? slash + 1 : name;
    return std::strcmp(file, "engine.so") == 0 || std::strcmp(file, "engine_srv.so") == 0 ||
           std::strcmp(file, "engine_ds_client.so") == 0;
}

struct RelocationSearch {
    std::vector<RelocationSite> sites;
    bool found_engine = false;
    bool malformed = false;
};

int find_engine_relocations(dl_phdr_info* info, std::size_t, void* context) {
    if (!engine_name(info->dlpi_name)) return 0;
    auto& search = *static_cast<RelocationSearch*>(context);
    search.found_engine = true;
    const auto base = static_cast<std::uintptr_t>(info->dlpi_addr);
    auto inside_load = [&](std::uintptr_t address, std::size_t bytes) {
        for (std::size_t i = 0; i < info->dlpi_phnum; ++i) {
            const auto& segment = info->dlpi_phdr[i];
            if (segment.p_type != PT_LOAD) continue;
            const auto begin = base + segment.p_vaddr;
            if (address >= begin && address - begin <= segment.p_memsz &&
                bytes <= segment.p_memsz - (address - begin)) return true;
        }
        return false;
    };
    auto dynamic_pointer = [&](Elf32_Addr raw, std::size_t bytes) -> const void* {
        // glibc relocates DT_* pointers in some ELF32 modules but leaves others
        // as virtual offsets. Accept only addresses inside a loaded segment.
        const auto absolute = static_cast<std::uintptr_t>(raw);
        if (inside_load(absolute, bytes)) return reinterpret_cast<const void*>(absolute);
        const auto relative = base + absolute;
        if (inside_load(relative, bytes)) return reinterpret_cast<const void*>(relative);
        return nullptr;
    };
    const Elf32_Dyn* dynamic = nullptr;
    std::size_t dynamic_count = 0;
    for (std::size_t i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const Elf32_Dyn*>(base + info->dlpi_phdr[i].p_vaddr);
            dynamic_count = info->dlpi_phdr[i].p_memsz / sizeof(Elf32_Dyn);
            break;
        }
    }
    if (!dynamic || dynamic_count == 0) { search.malformed = true; return 1; }
    const Elf32_Rel* rel = nullptr;
    const Elf32_Rel* plt = nullptr;
    std::size_t rel_bytes = 0, plt_bytes = 0, string_bytes = 0;
    const Elf32_Sym* symbols = nullptr;
    const char* strings = nullptr;
    for (std::size_t i = 0; i < dynamic_count && dynamic[i].d_tag != DT_NULL; ++i) {
        const auto* d = &dynamic[i];
        switch (d->d_tag) {
            case DT_REL: rel = reinterpret_cast<const Elf32_Rel*>(dynamic_pointer(d->d_un.d_ptr, 1)); break;
            case DT_RELSZ: rel_bytes = d->d_un.d_val; break;
            case DT_JMPREL: plt = reinterpret_cast<const Elf32_Rel*>(dynamic_pointer(d->d_un.d_ptr, 1)); break;
            case DT_PLTRELSZ: plt_bytes = d->d_un.d_val; break;
            case DT_SYMTAB: symbols = reinterpret_cast<const Elf32_Sym*>(dynamic_pointer(d->d_un.d_ptr, 1)); break;
            case DT_STRTAB: strings = reinterpret_cast<const char*>(dynamic_pointer(d->d_un.d_ptr, 1)); break;
            case DT_STRSZ: string_bytes = d->d_un.d_val; break;
        }
    }
    if (!symbols || !strings || string_bytes == 0 || !rel || rel_bytes % sizeof(Elf32_Rel) != 0 ||
        !inside_load(reinterpret_cast<std::uintptr_t>(strings), string_bytes) ||
        !inside_load(reinterpret_cast<std::uintptr_t>(rel), rel_bytes) ||
        (plt_bytes && (!plt || plt_bytes % sizeof(Elf32_Rel) != 0 ||
                       !inside_load(reinterpret_cast<std::uintptr_t>(plt), plt_bytes)))) {
        search.malformed = true;
        return 1;
    }
    auto collect = [&](const Elf32_Rel* entries, std::size_t bytes) {
        for (std::size_t i = 0; i < bytes / sizeof(Elf32_Rel); ++i) {
            const Elf32_Rel& entry = entries[i];
            const auto index = static_cast<std::size_t>(ELF32_R_SYM(entry.r_info));
            if (index > SIZE_MAX / sizeof(Elf32_Sym) ||
                !inside_load(reinterpret_cast<std::uintptr_t>(symbols) + index * sizeof(Elf32_Sym),
                             sizeof(Elf32_Sym))) { search.malformed = true; return; }
            const Elf32_Sym& symbol = symbols[index];
            if (symbol.st_name >= string_bytes) { search.malformed = true; return; }
            const char* name = strings + symbol.st_name;
            if (!std::memchr(name, 0, string_bytes - symbol.st_name)) {
                search.malformed = true;
                return;
            }
            if (std::strcmp(name, "send") != 0 && std::strcmp(name, "sendto") != 0 &&
                std::strcmp(name, "sendmsg") != 0) continue;
            // Every engine reference to these socket sends must be intercepted.
            // A new engine build using a different relocation must be reviewed.
            if (ELF32_R_TYPE(entry.r_info) != R_386_PC32) {
                search.malformed = true;
                return;
            }
            auto* displacement = reinterpret_cast<std::uint8_t*>(base + entry.r_offset);
            if (!inside_load(reinterpret_cast<std::uintptr_t>(displacement) - 1, 5) ||
                displacement[-1] != 0xe8) { search.malformed = true; return; }
            std::int32_t relative = 0;
            std::memcpy(&relative, displacement, sizeof(relative));
            search.sites.push_back({displacement, name, displacement + 4 + relative});
        }
    };
    collect(rel, rel_bytes);
    if (!search.malformed && plt_bytes) collect(plt, plt_bytes);
    return 1;
}

bool hook_engine_send_calls(bool& hooked) {
    RelocationSearch search;
    dl_iterate_phdr(&find_engine_relocations, &search);
    if (!search.found_engine || search.malformed || search.sites.empty()) return false;
    bool has_sendto = false;
    for (const auto& site : search.sites) {
        if (std::strcmp(site.name, "sendto") == 0) {
            has_sendto = true;
            if (!original_sendto) original_sendto = reinterpret_cast<SendTo>(site.target);
            else if (reinterpret_cast<void*>(original_sendto) != site.target) return false;
        } else if (std::strcmp(site.name, "sendmsg") == 0) {
            if (!original_sendmsg) original_sendmsg = reinterpret_cast<SendMsg>(site.target);
            else if (reinterpret_cast<void*>(original_sendmsg) != site.target) return false;
        } else {
            if (!original_send) original_send = reinterpret_cast<Send>(site.target);
            else if (reinterpret_cast<void*>(original_send) != site.target) return false;
        }
    }
    if (!has_sendto) return false;
    for (const auto& site : search.sites) {
        void* replacement = nullptr;
        if (std::strcmp(site.name, "sendto") == 0) replacement = reinterpret_cast<void*>(&checked_sendto);
        else if (std::strcmp(site.name, "sendmsg") == 0) replacement = reinterpret_cast<void*>(&checked_sendmsg);
        else replacement = reinterpret_cast<void*>(&checked_send);
        const auto difference = reinterpret_cast<std::intptr_t>(replacement) -
                                reinterpret_cast<std::intptr_t>(site.displacement + 4);
        const auto relative = static_cast<std::int32_t>(difference);
        if (static_cast<std::intptr_t>(relative) != difference ||
            !csgopatch::write_code(site.displacement, &relative, sizeof(relative))) return false;
        hooked = true;
    }
    csgopatch::Log::info("challenge guard hooked %zu engine socket send calls", search.sites.size());
    return true;
}

#endif

}  // namespace

bool ChallengeGuard::install(bool enabled) {
    if (!enabled) return false;
#if defined(_WIN32)
    complete_ = hook_engine_sendto();
    hooked_ = complete_;
#else
    complete_ = hook_engine_send_calls(hooked_);
#endif
    if (complete_) csgopatch::Log::info("experimental challenge packet guard installed");
    else csgopatch::Log::warn("experimental challenge packet guard could not be installed");
    return complete_;
}

}  // namespace legacyfix
