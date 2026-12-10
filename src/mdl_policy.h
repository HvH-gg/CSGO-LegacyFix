#pragma once

#include <cstddef>
#include <cstdint>

namespace legacyfix {

// Only paths that can address a local .mdl are accepted for inspection.
bool safe_mdl_path(const char* path);
bool is_mdl_path(const char* path);

enum class MdlHeaderState { Safe, Unverifiable, Dangerous };

// The vulnerable client writes four bytes at studiohdr2index + 0x30.
// The header buffer only needs to contain bytes through offset 0x193.
MdlHeaderState classify_mdl_header(const std::uint8_t* header, std::size_t header_length,
                                   std::size_t file_length);
bool safe_mdl_header(const std::uint8_t* header, std::size_t header_length,
                     std::size_t file_length);

}  // namespace legacyfix
