#include "mdl_policy.h"

#include <cstring>

namespace legacyfix {
namespace {

constexpr std::size_t kStudioHdr2Offset = 0x190;
constexpr std::size_t kWriteEndSlack = 0x34;

char lower_ascii(char value) {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

}  // namespace

bool is_mdl_path(const char* path) {
    if (!path) return false;
    const std::size_t length = std::strlen(path);
    if (length < 5) return false;
    const char* suffix = path + length - 4;
    return lower_ascii(suffix[0]) == '.' && lower_ascii(suffix[1]) == 'm' &&
           lower_ascii(suffix[2]) == 'd' && lower_ascii(suffix[3]) == 'l';
}

bool safe_mdl_path(const char* path) {
    if (!is_mdl_path(path) || std::strlen(path) > 260 ||
        path[0] == '/' || path[0] == '\\' || path[0] == '.') return false;
    const char* segment = path;
    for (const char* p = path; ; ++p) {
        const unsigned char ch = static_cast<unsigned char>(*p);
        if (ch == '\0' || ch == '/' || ch == '\\') {
            const std::size_t length = static_cast<std::size_t>(p - segment);
            if (length == 0 || (length == 1 && segment[0] == '.') ||
                (length == 2 && segment[0] == '.' && segment[1] == '.')) return false;
            if (ch == '\0') return true;
            segment = p + 1;
        } else if (ch < 32 || ch == 127 || ch == ':') {
            return false;
        }
    }
}

MdlHeaderState classify_mdl_header(const std::uint8_t* header, std::size_t header_length,
                                   std::size_t file_length) {
    if (!header || header_length < kStudioHdr2Offset + 4 ||
        file_length < kStudioHdr2Offset + 4 ||
        std::memcmp(header, "IDST", 4) != 0) return MdlHeaderState::Unverifiable;
    const std::size_t index = std::size_t(header[kStudioHdr2Offset]) |
                              (std::size_t(header[kStudioHdr2Offset + 1]) << 8) |
                              (std::size_t(header[kStudioHdr2Offset + 2]) << 16) |
                              (std::size_t(header[kStudioHdr2Offset + 3]) << 24);
    if (index == 0) return MdlHeaderState::Safe;  // No studiohdr2 write path.
    return index <= 0x7fffffff && file_length >= kWriteEndSlack &&
           index <= file_length - kWriteEndSlack
        ? MdlHeaderState::Safe : MdlHeaderState::Dangerous;
}

bool safe_mdl_header(const std::uint8_t* header, std::size_t header_length,
                     std::size_t file_length) {
    return classify_mdl_header(header, header_length, file_length) == MdlHeaderState::Safe;
}

}  // namespace legacyfix
