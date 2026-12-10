#include "challenge_policy.h"

#include <cstring>

namespace legacyfix {
namespace {

constexpr std::size_t kMaxKeyBytes = 1024;
constexpr std::size_t kMaxChallengePacket = 4096;

std::uint32_t u32(const std::uint8_t* p) {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) |
           (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}

bool skip_string(const std::uint8_t* data, std::size_t length, std::size_t& at,
                 std::size_t max_length) {
    if (at >= length) return false;
    const void* end = std::memchr(data + at, 0, length - at);
    if (!end) return false;
    const auto count = static_cast<const std::uint8_t*>(end) - (data + at);
    if (count > static_cast<std::ptrdiff_t>(max_length)) return false;
    at += static_cast<std::size_t>(count) + 1;
    return true;
}

bool skip_key(const std::uint8_t* data, std::size_t length, std::size_t& at) {
    if (length - at < 4) return false;
    const std::uint32_t bytes = u32(data + at);
    at += 4;
    if (bytes == 0 || bytes > kMaxKeyBytes || bytes > length - at) return false;
    at += bytes;
    return true;
}

}  // namespace

bool safe_challenge_datagram(const std::uint8_t* data, std::size_t length) {
    if (!data) return length == 0;
    if (length < 5 || std::memcmp(data, "\xff\xff\xff\xff" "A", 5) != 0)
        return true;
    // A2S_PLAYER/A2S_RULES use the same connectionless 'A' with only a u32.
    if (length == 9) return true;
    if (length > kMaxChallengePacket) return false;
    const auto* body = data + 5;
    const std::size_t size = length - 5;
    if (size < 20) return false;
    // Steam auth uses the modern encrypted keys below. A legacy key length
    // in the fixed header must be zero; nonzero is not a valid CS:GO reply.
    if (u32(body + 4) == 3 && (body[8] != 0 || body[9] != 0)) return false;
    std::size_t at = 19;
    if (!skip_string(body, size, at, 128) || size - at < 4) return false;
    at += 4;  // protocol
    if (!skip_string(body, size, at, 64) || size - at < 12) return false;
    at += 11;  // password, cookie, friends, Valve
    const std::uint8_t encrypted = body[at++];
    if (encrypted > 1) return false;
    if (encrypted == 0) return true;
    return skip_key(body, size, at) && skip_key(body, size, at);
}

}  // namespace legacyfix
