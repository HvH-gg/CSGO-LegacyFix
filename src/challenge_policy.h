#pragma once

#include <cstddef>
#include <cstdint>

namespace legacyfix {

// Checks outgoing connectionless S2C_CHALLENGE packets before they reach UDP.
// Other packet types, including the four-byte A2S query challenge, are left alone.
bool safe_challenge_datagram(const std::uint8_t* data, std::size_t length);

}  // namespace legacyfix
